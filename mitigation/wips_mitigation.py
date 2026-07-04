import csv
import os
import glob
import io
import subprocess
import time
import threading
import logging
from scapy.all import RadioTap, Dot11, Dot11Deauth, sendp

from mitigation.containment_manager import (
    is_containment_active,
    register_containment,
    unregister_containment
)

LOG_DIR = os.path.join(
    os.path.dirname(__file__),
    "..",
    "logs"
)
LOG_PATH = os.path.abspath(
    os.path.join(LOG_DIR, "wips_activity.log")
)

os.makedirs(LOG_DIR, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - [%(levelname)s] - %(message)s',
    handlers=[
        logging.FileHandler(LOG_PATH),
        logging.StreamHandler()
    ]
)

INTERFACE_MONITEUR = "wlo1mon"
CONTAINMENT_DURATION = 60
DISCOVERY_TIMEOUT = 15        # secondes d'écoute airodump avant confinement
CONTAINMENT_THREADS = 3       # threads scapy parallèles
RECHECK_INTERVAL = 10      # secondes entre la fin d'un cycle et la vérification
SCAN_INTERVAL = 5          # durée de chaque scan airodump (au lieu de 15s fixe)
MISS_THRESHOLD = 3         # scans consécutifs sans voir le rogue → arrêt
MAX_CONTAINMENT_CYCLES = 20 # sécurité : évite une boucle infinie


# ──────────────────────────────────────────────────────────────
#  ÉTAPE 1 — Découverte clients via airodump-ng
# ──────────────────────────────────────────────────────────────

def discover_clients_airodump(rogue_mac: str, iface: str,
                               timeout: int = DISCOVERY_TIMEOUT) -> list:
    output_prefix = f"/tmp/wips_{rogue_mac.replace(':', '')}"

    try:
        proc = subprocess.Popen([
            "airodump-ng", "--bssid", rogue_mac,
            "--output-format", "csv",
            "--write", output_prefix, iface
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception as e:
        logging.error(f"[DISCOVERY] Impossible de lancer airodump-ng : {e}")
        return []

    logging.info(f"[DISCOVERY] Écoute airodump-ng ({timeout}s) sur {rogue_mac}...")
    time.sleep(timeout)
    proc.terminate()
    proc.wait()

    clients = set()
    csv_path = output_prefix + "-01.csv"

    try:
        with open(csv_path, "r", errors="ignore") as f:
            content = f.read()

        # Fix 2 : normalisation \r\n → \n pour compatibilité toutes versions
        sections = content.replace("\r\n", "\n").split("\n\n")

        if len(sections) >= 2:
            reader = csv.reader(io.StringIO(sections[1]))
            for row in reader:
                if len(row) >= 6:
                    station_mac      = row[0].strip()
                    associated_bssid = row[5].strip()
                    if (associated_bssid.upper() == rogue_mac.upper()
                            and station_mac
                            and station_mac != "Station MAC"
                            and station_mac != "ff:ff:ff:ff:ff:ff"):
                        clients.add(station_mac)

    except FileNotFoundError:
        logging.warning("[DISCOVERY] Fichier CSV introuvable — broadcast uniquement.")
    except Exception as e:
        logging.error(f"[DISCOVERY] Erreur parsing CSV : {e}")

    finally:
        # Fix 3 : nettoyage automatique des fichiers temporaires
        for f in glob.glob(output_prefix + "*"):
            try:
                os.remove(f)
            except Exception:
                pass

    logging.info(f"[DISCOVERY] {len(clients)} client(s) : {clients or 'aucun'}")
    return list(clients)


# ──────────────────────────────────────────────────────────────
#  ÉTAPE 2 — Confinement radio via scapy (multi-thread, ciblé)
# ──────────────────────────────────────────────────────────────

def air_containment(rogue_mac: str, duration_sec: int = CONTAINMENT_DURATION,
                    client_list: list = None):
    """
    CONTRE-ATTAQUE RADIO — version renforcée.

    Stratégies combinées :
      - Broadcast  : AP → toutes stations (filet large)
      - Unicast    : AP → chaque client connu individuellement
      - Inverse    : Client usurpé → AP (force désassociation côté AP)

    Paramètres
    ----------
    rogue_mac    : BSSID de l'AP malveillant
    duration_sec : durée totale du confinement
    client_list  : MACs victimes récupérées par airodump (peut être vide)
    """
    
    client_list = client_list or []
    end_time = time.time() + duration_sec
    counters = {"sent": 0}
    lock = threading.Lock()

    frame_broadcast = (
        RadioTap()
        / Dot11(addr1="ff:ff:ff:ff:ff:ff", addr2=rogue_mac, addr3=rogue_mac)
        / Dot11Deauth(reason=7)
    )

    targeted_frames = []
    for client_mac in client_list:
        targeted_frames.append(
            RadioTap()
            / Dot11(addr1=client_mac, addr2=rogue_mac, addr3=rogue_mac)
            / Dot11Deauth(reason=7)
        )
        targeted_frames.append(
            RadioTap()
            / Dot11(addr1=rogue_mac, addr2=client_mac, addr3=rogue_mac)
            / Dot11Deauth(reason=7)
        )
    # ── Worker d'injection ───────────────────────────────────

    def worker(frames: list, burst: int = 5):
        local_count = 0
        while time.time() < end_time:
            try:
                sendp(frames * burst, iface=INTERFACE_MONITEUR,
                      verbose=False, inter=0)
                local_count += len(frames) * burst
            except Exception as e:
                logging.error(f"[MITIGATION RADIO] Erreur injection : {e}")
                break
        with lock:
            counters["sent"] += local_count

    frame_sets = [[frame_broadcast]]

    if targeted_frames:
        # Fix 1 : évite la division par zéro si CONTAINMENT_THREADS = 1
        worker_threads = max(1, CONTAINMENT_THREADS - 1)
        chunk_size = max(2, len(targeted_frames) // worker_threads)
        for i in range(0, len(targeted_frames), chunk_size):
            frame_sets.append(targeted_frames[i:i + chunk_size])
    else:
        for _ in range(CONTAINMENT_THREADS - 1):
            frame_sets.append([frame_broadcast])

    pool = []
    for frame_set in frame_sets[:CONTAINMENT_THREADS]:
        t = threading.Thread(target=worker, args=(frame_set,), daemon=True)
        t.start()
        pool.append(t)

    for t in pool:
        # Fix 5 : timeout de sécurité, évite un join() bloquant indéfiniment
        t.join(timeout=duration_sec + 5)

    logging.info(
        f"[MITIGATION RADIO] Fin. {counters['sent']} trames "
        f"(~{counters['sent'] // max(1, duration_sec)}/sec)"
    )
    unregister_containment(rogue_mac)
    return counters["sent"]


def is_rogue_still_active(rogue_mac: str, iface: str,
                            probe_duration: int = 8) -> bool:
    """
    Écoute passive courte via airodump pour vérifier si le rogue AP
    émet toujours des Beacon frames.
    Retourne True si le BSSID est encore visible.
    """
    output_prefix = f"/tmp/wips_check_{rogue_mac.replace(':', '')}"
    
    try:
        proc = subprocess.Popen([
            "airodump-ng", "--bssid", rogue_mac,
            "--output-format", "csv",
            "--write", output_prefix, iface
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    
        time.sleep(probe_duration)
        proc.terminate()
        proc.wait()
    
        csv_path = output_prefix + "-01.csv"
        with open(csv_path, "r", errors="ignore") as f:
            content = f.read()
    
        # Le BSSID apparaît dans la section APs si l'AP émet encore
        still_active = rogue_mac.upper() in content.upper()
    
    except Exception as e:
        logging.warning(f"[RECHECK] Erreur vérification : {e}")
        still_active = False
    
    finally:
        for f in glob.glob(output_prefix + "*"):
            try:
                os.remove(f)
            except Exception:
                pass
    
    logging.info(
        f"[RECHECK] {rogue_mac} → "
        f"{'TOUJOURS ACTIF' if still_active else 'disparu du spectre'}"
    )
    return still_active


# ──────────────────────────────────────────────────────────────
#  Pipeline complet : découverte → confinement
# ──────────────────────────────────────────────────────────────

def run_full_containment(rogue_mac: str):
    """
    Pipeline parallèle :
      Thread A — discovery_loop   : airodump en boucle de 5s, met à jour shared_clients
      Thread B — containment_loop : relit shared_clients à chaque burst, cible immédiatement
                                    les nouveaux clients sans attendre la fin du cycle
    Arrêt automatique dès que le rogue AP est absent 3 scans consécutifs.
    """
    stop_event    = threading.Event()
    shared_clients = set()
    clients_lock  = threading.Lock()

    # ── Thread A : découverte continue ──────────────────────────────────────

    def discovery_loop():
        consecutive_misses = 0

        while not stop_event.is_set():
            output_prefix = f"/tmp/wips_live_{rogue_mac.replace(':', '')}"

            try:
                proc = subprocess.Popen([
                    "airodump-ng", "--bssid", rogue_mac,
                    "--output-format", "csv",
                    "--write", output_prefix, INTERFACE_MONITEUR
                ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

                time.sleep(SCAN_INTERVAL)
                proc.terminate()
                proc.wait()

                new_clients = set()
                rogue_seen  = False

                try:
                    with open(output_prefix + "-01.csv", "r", errors="ignore") as f:
                        content = f.read()

                    sections = content.replace("\r\n", "\n").split("\n\n")

                    # Vérifie si le rogue émet encore (section APs)
                    if sections:
                        rogue_seen = rogue_mac.upper() in sections[0].upper()

                    # Parse les clients associés
                    if len(sections) >= 2:
                        for row in csv.reader(io.StringIO(sections[1])):
                            if len(row) >= 6:
                                station = row[0].strip()
                                bssid   = row[5].strip()
                                if (bssid.upper() == rogue_mac.upper()
                                        and station
                                        and station != "Station MAC"
                                        and station != "ff:ff:ff:ff:ff:ff"):
                                    new_clients.add(station)

                except FileNotFoundError:
                    pass

                finally:
                    for f in glob.glob(output_prefix + "*"):
                        try:
                            os.remove(f)
                        except Exception:
                            pass

                # Mise à jour du pool de cibles
                with clients_lock:
                    before = len(shared_clients)
                    shared_clients.update(new_clients)
                    added = len(shared_clients) - before

                if added:
                    logging.warning(
                        f"[DISCOVERY] +{added} nouveau(x) client(s) "
                        f"→ ciblage immédiat | total={len(shared_clients)}"
                    )

                # Détection disparition du rogue
                if rogue_seen:
                    consecutive_misses = 0
                else:
                    consecutive_misses += 1
                    logging.info(
                        f"[DISCOVERY] AP non détecté "
                        f"({consecutive_misses}/{MISS_THRESHOLD})"
                    )
                    if consecutive_misses >= MISS_THRESHOLD:
                        logging.info(
                            f"[PIPELINE] {rogue_mac} absent "
                            f"{MISS_THRESHOLD} scans consécutifs → arrêt"
                        )
                        stop_event.set()

            except Exception as e:
                logging.error(f"[DISCOVERY] Erreur : {e}")

# ── Thread B : confinement dynamique ──

def containment_loop():
        """
        Relit shared_clients à chaque burst → tout nouveau client détecté
        par discovery_loop est ciblé dès le burst suivant (~0.1s de latence).
        """
        counters = {"sent": 0}
        lock     = threading.Lock()
        max_duration = SCAN_INTERVAL * MAX_CONTAINMENT_CYCLES * MISS_THRESHOLD

        def make_frames(client_snapshot: set) -> list:
            frames = [
                # Broadcast permanent
                RadioTap()
                / Dot11(addr1="ff:ff:ff:ff:ff:ff",
                        addr2=rogue_mac, addr3=rogue_mac)
                / Dot11Deauth(reason=7)
            ]
            for client_mac in client_snapshot:
                # AP → client
                frames.append(
                    RadioTap()
                    / Dot11(addr1=client_mac,
                            addr2=rogue_mac, addr3=rogue_mac)
                    / Dot11Deauth(reason=7)
                )
                # Client → AP (usurpation)
                frames.append(
                    RadioTap()
                    / Dot11(addr1=rogue_mac,
                            addr2=client_mac, addr3=rogue_mac)
                    / Dot11Deauth(reason=7)
                )
            return frames

        def worker():
            local_count = 0
            end_time    = time.time() + max_duration

            while not stop_event.is_set() and time.time() < end_time:
                # Snapshot thread-safe des clients connus à cet instant
                with clients_lock:
                    snapshot = set(shared_clients)

                frames = make_frames(snapshot)

                try:
                    sendp(frames * 5, iface=INTERFACE_MONITEUR,
                          verbose=False, inter=0)
                    local_count += len(frames) * 5
                except Exception as e:
                    logging.error(f"[MITIGATION RADIO] Erreur injection : {e}")
                    break

            with lock:
                counters["sent"] += local_count

        pool = [
            threading.Thread(target=worker, daemon=True)
            for _ in range(CONTAINMENT_THREADS)
        ]
        for t in pool:
            t.start()
        for t in pool:
            t.join(timeout=max_duration + 10)

        logging.info(
            f"[MITIGATION RADIO] Fin. "
            f"{counters['sent']} trames | "
            f"{len(shared_clients)} client(s) ciblé(s)"
        )
        unregister_containment(rogue_mac)

    # ── Lancement parallèle ─────────────────────────────────────────────────

    logging.warning(f"[PIPELINE] Démarrage pipeline parallèle → {rogue_mac}")

    t_disc = threading.Thread(target=discovery_loop, daemon=True)
    t_cont = threading.Thread(target=containment_loop, daemon=True)

    t_disc.start()
    t_cont.start()

    t_disc.join()
    stop_event.set()            # garantit l'arrêt du confinement si discovery sort
    t_cont.join(timeout=30)

    logging.info(f"[PIPELINE] Pipeline terminé pour {rogue_mac}")


# ──────────────────────────────────────────────────────────────
#  Aiguilleur central — inchangé dans sa logique
# ──────────────────────────────────────────────────────────────

def execute_mitigation(threat_type, target_mac):
    """
    Aiguilleur central du WIPS.
    Prend en entrée la menace standardisée par l'ALERT_MAP
    et applique la réponse adaptée.
    """
    if threat_type == "UNKNOWN":
        logging.info(f"[WIPS] Alerte non répertoriée provenant de {target_mac}. Aucun blocage requis.")
        return "NO_ACTION_UNKNOWN"

    logging.info(f"[WIPS] Traitement de la menace : {threat_type} | Cible : {target_mac}")

    # --- CATÉGORIE 1 : Faux AP — pipeline découverte + confinement radio ---
    if threat_type in ["EVIL_TWIN", "KARMA_ATTACK"]:

        if is_containment_active(target_mac):
            logging.info(f"[WIPS] Confinement déjà actif pour {target_mac}")
            return "CONTAINMENT_ALREADY_RUNNING"

        register_containment(target_mac, duration=CONTAINMENT_DURATION)
        logging.info(f"[WIPS] Démarrage pipeline asynchrone pour {target_mac}")

        threading.Thread(
            target=run_full_containment,   # ← pipeline complet
            args=(target_mac,),
            daemon=True
        ).start()

        return "RADIO_CONTAINMENT_STARTED"

    # --- CATÉGORIE 2 : DoS radio ---
    elif threat_type == "DEAUTH_ATTACK":

        if is_containment_active(target_mac):
            logging.info(f"[WIPS] DEAUTH généré par un confinement actif sur {target_mac}")
            return "SELF_GENERATED_DEAUTH"

        logging.critical(f"[ALERTE DOS] Flood deauth par {target_mac}. Sur-injection évitée.")
        return "DOS_DEFENSE_LOGGED"

    # --- CATÉGORIE 3 : Attaques cryptographiques ---
    elif threat_type in ["KRACK_ATTACK", "WPA_DOWNGRADE", "WPS_BRUTEFORCE"]:
        logging.critical(f"[SECURITE CRYPTO] Exploitation protocole ({threat_type}) sur {target_mac}.")
        return "CRYPTO_ALERT_RAISED"

    # --- CATÉGORIE 4 : AP suspect ---
    elif threat_type == "SUSPICIOUS_AP":
        logging.warning(f"[SURVEILLANCE] Comportement suspect AP {target_mac}. File de surveillance.")
        return "MONITORING_ENGAGED"

    # --- CATÉGORIE 5 : Couche réseau filaire ---
    elif threat_type == "DHCP_SPOOF":
        logging.critical(f"[ALERTE LAN] DHCP Spoofing depuis {target_mac}. Blocage port requis.")
        return "LAN_MITIGATION_REQUIRED"

    else:
        logging.info(f"[LOG] Événement {threat_type} pour {target_mac} consigné.")
        return "EVENT_LOGGED"
