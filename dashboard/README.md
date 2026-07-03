# WIPS Dashboard — SOC/SIEM Platform

Dashboard Flask professionnel pour le projet de mémoire :
**Conception et implémentation d'une solution WIDS/WIPS open source**

## Stack
- Backend : Flask + SQLite3 + Jinja2
- Frontend : Bootstrap 5 + Chart.js + Bootstrap Icons
- Style : Dark SOC/SIEM (inspiré Splunk, Wazuh, Kibana)

## Structure
```
dashboard/
├── app.py                  # Application Flask principale
├── requirements.txt
├── database/
│   └── wips.db             # Base SQLite (lecture seule par le dashboard)
├── templates/
│   ├── base.html           # Layout + sidebar + topbar
│   ├── dashboard.html      # Vue SOC globale (KPIs + charts)
│   ├── incidents.html      # Liste incidents (tri, filtre, pagination)
│   ├── incident_detail.html# Détail + alertes + mitigations corrélées
│   ├── alerts.html         # Alertes brutes
│   ├── mitigations.html    # Actions de mitigation
│   ├── authorized_aps.html # CRUD APs autorisés
│   └── settings.html       # Info système + API endpoints
├── static/
│   ├── css/style.css       # Thème dark complet
│   ├── js/dashboard.js     # Charts + auto-refresh AJAX
│   └── img/favicon.svg
└── api/                    # (répertoire réservé)
```

## Installation & Démarrage

```bash
# 1. Installer Flask
pip install flask

# 2. (Optionnel) Générer des données de démo
python init_db.py

# 3. Lancer le dashboard
python app.py

# Ouvrir : http://localhost:5000
```

## API REST

| Endpoint              | Description                    |
|-----------------------|--------------------------------|
| `GET /api/stats`      | KPIs globaux (JSON)            |
| `GET /api/incidents`  | Liste incidents                |
| `GET /api/alerts`     | Alertes brutes                 |
| `GET /api/mitigations`| Actions de mitigation          |
| `GET /api/authorized_aps` | APs autorisés              |

## Fonctionnalités

- ✅ Dashboard SOC avec 6 KPIs animés
- ✅ 4 graphiques Chart.js (ligne, 2x doughnut, barre)
- ✅ Auto-refresh AJAX toutes les 5 secondes
- ✅ Incidents : tri, filtres sévérité/statut, pagination, recherche instantanée
- ✅ Détail incident : alertes + mitigations corrélées (threat_type + MAC)
- ✅ Alertes brutes : filtres type + sévérité
- ✅ Mitigations : stats succès/échec/simulé
- ✅ APs Autorisés : CRUD complet (add/edit/delete via modals)
- ✅ Badges sévérité colorés (CRITICAL/HIGH/MEDIUM/LOW)
- ✅ Badges threat type colorés (EVIL_TWIN, DEAUTH, KARMA, ROGUE_AP...)
- ✅ API REST JSON
- ✅ Sidebar fixe responsive + topbar clock
- ✅ Design dark mode natif #0f172a / #1e293b
