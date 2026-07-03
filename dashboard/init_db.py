import sqlite3
import time
import random

DB_PATH = "database/wips.db"

conn = sqlite3.connect(DB_PATH)
c = conn.cursor()

c.execute('''CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp REAL,
    alert_name TEXT,
    threat_type TEXT,
    severity TEXT,
    source_mac TEXT,
    description TEXT
)''')

c.execute('''CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    threat_type TEXT,
    source_mac TEXT,
    severity TEXT,
    first_seen REAL,
    last_seen REAL,
    occurrences INTEGER,
    status TEXT
)''')

c.execute('''CREATE TABLE IF NOT EXISTS mitigation_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp REAL,
    threat_type TEXT,
    severity TEXT,
    source_mac TEXT,
    action TEXT,
    status TEXT
)''')

c.execute('''CREATE TABLE IF NOT EXISTS authorized_aps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ssid TEXT,
    bssid TEXT,
    location TEXT
)''')

threat_types = ["EVIL_TWIN","DEAUTH_ATTACK","KARMA_ATTACK","ROGUE_AP","OTHER"]
severities = ["LOW","MEDIUM","HIGH","CRITICAL"]
macs = ["AA:BB:CC:DD:EE:FF","11:22:33:44:55:66","DE:AD:BE:EF:00:01","CA:FE:BA:BE:12:34","00:11:22:33:44:55"]
alert_names = ["Deauth Frame Flood","Evil Twin Detected","Karma Attack","Rogue AP Scan","Beacon Flood","Probe Spoof"]
now = time.time()

for i in range(80):
    ts = now - random.randint(0, 86400)
    ttype = random.choice(threat_types)
    sev = random.choice(severities)
    mac = random.choice(macs)
    aname = random.choice(alert_names)
    desc = f"Detected {ttype} from {mac} - pattern matched rule #{random.randint(100,999)}"
    c.execute("INSERT INTO alerts (timestamp, alert_name, threat_type, severity, source_mac, description) VALUES (?,?,?,?,?,?)",
              (ts, aname, ttype, sev, mac, desc))

statuses = ["OPEN","INVESTIGATING","CLOSED"]
for i in range(20):
    ttype = random.choice(threat_types)
    mac = random.choice(macs)
    sev = random.choice(severities)
    fs = now - random.randint(3600, 172800)
    ls = fs + random.randint(300, 7200)
    occ = random.randint(1, 50)
    st = random.choice(statuses)
    c.execute("INSERT INTO incidents (threat_type, source_mac, severity, first_seen, last_seen, occurrences, status) VALUES (?,?,?,?,?,?,?)",
              (ttype, mac, sev, fs, ls, occ, st))

actions = ["DEAUTH_CLIENT","BLOCK_MAC","ALERT_ADMIN","CONTAINMENT","LOG_ONLY"]
mst = ["SIMULATED","SUCCESS","FAILED"]
for i in range(30):
    ts = now - random.randint(0, 86400)
    ttype = random.choice(threat_types)
    sev = random.choice(severities)
    mac = random.choice(macs)
    act = random.choice(actions)
    st = random.choice(mst)
    c.execute("INSERT INTO mitigation_actions (timestamp, threat_type, severity, source_mac, action, status) VALUES (?,?,?,?,?,?)",
              (ts, ttype, sev, mac, act, st))

ap_data = [
    ("CorpWLAN-5G","00:1A:2B:3C:4D:5E","Bâtiment A - RDC"),
    ("CorpWLAN-2.4G","00:1A:2B:3C:4D:5F","Bâtiment A - RDC"),
    ("CorpWLAN-Guest","AA:BB:CC:11:22:33","Réception"),
    ("CorpWLAN-IoT","FF:EE:DD:CC:BB:AA","Datacenter"),
    ("CorpWLAN-5G","11:22:33:44:55:66","Bâtiment B - 1er"),
]
for ssid, bssid, loc in ap_data:
    c.execute("INSERT INTO authorized_aps (ssid, bssid, location) VALUES (?,?,?)", (ssid, bssid, loc))

conn.commit()
conn.close()
print("DB initialisée avec données de demo.")
