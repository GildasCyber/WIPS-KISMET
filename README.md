# 🛡️ WIPS Kismet Project

Système WIDS/WIPS basé sur Kismet pour la détection, la corrélation et la réponse aux incidents Wi-Fi.

## 📖 Présentation

**WIPS Kismet Project** est une plateforme de détection et de réponse aux intrusions Wi-Fi (WIDS/WIPS) développée à partir de **Kismet**, **Python** et **Flask**.

Le système collecte les alertes de sécurité générées par Kismet en temps réel, analyse les événements, corrèle les incidents, classe les menaces selon leur criticité, notifie les administrateurs et fournit un tableau de bord de supervision de type SOC.

Ce projet a été conçu dans le cadre d'un apprentissage avancé de la cybersécurité défensive, avec un focus sur la sécurité des réseaux sans fil et l'automatisation de la réponse aux incidents.

---

## 🎯 Objectifs

Le projet vise à mettre en œuvre un système capable de :

* Détecter les menaces Wi-Fi en temps réel ;
* Analyser et classifier les alertes de sécurité ;
* Corréler plusieurs événements liés à un même incident ;
* Centraliser les données dans une base de données ;
* Notifier automatiquement les administrateurs ;
* Fournir une interface de supervision moderne ;
* Déclencher des actions de mitigation adaptées aux menaces détectées.

---

## 🚀 Fonctionnalités principales

### 📡 Collecte temps réel

* Connexion au EventBus WebSocket de Kismet
* Réception et traitement des alertes en continu
* Surveillance permanente du spectre Wi-Fi

### 🧠 Analyse des menaces

* Normalisation des alertes Kismet
* Mappage vers des catégories de menaces standardisées
* Classification selon le niveau de criticité
* Priorisation des événements de sécurité

### 🔗 Corrélation des incidents

* Détection des événements répétitifs
* Regroupement des alertes liées
* Réduction des doublons
* Création et suivi des incidents

### ⚡ Réponse automatisée

* Déclenchement de mesures de mitigation
* Gestion des confinements
* Journalisation des actions réalisées
* Escalade des événements critiques

### 📊 Supervision SOC

* Tableau de bord Flask
* Visualisation des alertes en temps réel
* Suivi des incidents
* Statistiques de sécurité
* Historique des actions de mitigation

### 📣 Notifications

* Intégration Telegram
* Alertes temps réel
* Notification automatique des incidents critiques

---

## 🏗️ Architecture du système

```text
Kismet
    │
    ▼
EventBus WebSocket
    │
    ▼
Collecteur
    │
    ▼
Mappage des alertes
    │
    ▼
Classification des menaces
    │
    ▼
Moteur de corrélation
    │
    ▼
Base de données SQLite
    │
 ┌──┴──────────────┐
 ▼                 ▼
Dashboard       Notifications
 Flask           Telegram
                    │
                    ▼
            Moteur de mitigation

```
![Architecture du système](docs/screenshots/architecture.png) 

---

## 🔍 Menaces détectées

Le système est capable de détecter et traiter différents types d'attaques Wi-Fi :

| Alerte Kismet | Menace identifiée              |
| ------------- | ------------------------------ |
| APSPOOF       | Evil Twin                      |
| DEAUTHFLOOD   | Attaque de désauthentification |
| BCASTDISCON   | Attaque de désauthentification |
| KARMAOUI      | Attaque Karma                  |
| WPSBRUTE      | Force brute WPS                |
| CRYPTODROP    | Dégradation WPA                |
| NONCEREUSE    | Activité liée à KRACK          |
| DHCPCLIENTID  | Usurpation DHCP                |
| CHANCHANGE    | Point d'accès suspect          |
| BEACONRATE    | Point d'accès suspect          |

---

## 📂 Structure du projet

```bash
.
├── analyzer/
├── collector/
├── configs/
├── dashboard/
├── data/
├── database/
├── mitigation/
├── notifications/
├── config.py
├── main.py
├── requirements.txt
└── README.md
```

---

## 🛠️ Technologies utilisées

### Développement

* Python
* Flask
* SQLite

### Sécurité Wi-Fi

* Kismet
* WebSocket
* Scapy

### Notifications

* Telegram Bot API

### Système

* Linux

---

## ⚙️ Installation

### 1. Cloner le dépôt

```bash
git clone https://github.com/votre-utilisateur/WIPS-Kismet.git

cd WIPS-Kismet
```

### 2. Créer un environnement virtuel

```bash
python3 -m venv .venv

source .venv/bin/activate
```

### 3. Installer les dépendances

```bash
pip install -r requirements.txt
```

### 4. Configurer le projet

Modifier le fichier :

```python
config.py
```

et renseigner :

* L'URL du WebSocket Kismet
* Les identifiants Kismet
* Le token du bot Telegram
* L'identifiant du chat Telegram


## ⚠️ Prérequis d'exécution

Ce projet ne remplace pas Kismet et ne fonctionne pas de manière autonome.

Le moteur WIPS se connecte au serveur Kismet afin de recevoir les alertes de sécurité Wi-Fi en temps réel.
Il est donc indispensable d'avoir **Kismet déjà installé, démarré et correctement configuré** avant de lancer ce projet.

En particulier, Kismet doit déjà être configuré avec :

* les **sources de données** à surveiller, par exemple les cartes Wi-Fi en mode moniteur ;
* les **points d'accès autorisés ou à surveiller**, selon votre environnement ;
* les paramètres nécessaires pour exposer l'**EventBus WebSocket** utilisé par l'application.

L'architecture de déploiement est la suivante :

```text
Carte Wi-Fi en mode moniteur
            │
            ▼
        Kismet
            │
    EventBus WebSocket
            │
            ▼
      WIPS Kismet
      (main.py)
            │
 ┌──────────┼──────────┐
 ▼          ▼          ▼
SQLite   Telegram   Dashboard
```

Avant de lancer le projet, il est nécessaire de démarrer Kismet avec sa configuration déjà en place :

```bash
sudo kismet
```

Une fois Kismet opérationnel et connecté à ses sources de données, lancer le moteur WIPS :

```bash
python3 main.py
```

> Note : `main.py` démarre également le **dashboard Flask** en arrière-plan.
> Au démarrage, le processus imprimera les URLs d'accès utiles :
>
> - Local : http://127.0.0.1:5000
> - Sur le réseau : http://<machine-ip>:5000 (si l'hôte est accessible depuis le réseau)

Si vous préférez lancer le dashboard séparément (par exemple en développement), vous pouvez exécuter :

```bash
python3 dashboard/app.py
```

---

## 📊 Tableau de bord

Le dashboard permet notamment :

* La visualisation des alertes en temps réel ;
* Le suivi des incidents ;
* L'affichage des statistiques de sécurité ;
* La consultation des actions de mitigation ;
* La gestion des points d'accès autorisés.

### Captures d'écran

![Tableau de bord](docs/screenshots/dashboard.png) ![Liste des incidents](docs/screenshots/incidents.png) ![Liste des alertes](docs/screenshots/alerts.png)

---

## 🔮 Améliorations futures

* Déploiement multi-capteurs
* Génération automatique de rapports PDF
* Système avancé de scoring des risques
* Conteneurisation Docker
* Gestion des utilisateurs et des rôles
* Intégration avec des SIEM externes
* Développement d'un plugin natif Kismet

---

## 👨‍💻 Auteur

Développé par **GildasCyber**.

Projet de cybersécurité orienté Blue Team visant à concevoir une plateforme de détection et de réponse aux intrusions Wi-Fi basée sur Kismet.

Le projet combine surveillance réseau, analyse de menaces, corrélation d'événements, notifications temps réel et supervision SOC au sein d'une architecture modulaire développée en Python.

