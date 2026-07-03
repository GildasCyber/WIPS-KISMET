"""
WIDS/WIPS Dashboard - Flask Application
Professional SOC/SIEM-style interface
"""

import sqlite3
import os
import time
import flask
from flask import Flask, render_template, request, redirect, url_for, flash, jsonify
from datetime import datetime

app = Flask(__name__)
app.secret_key = "wips-dashboard-secret-2024"

DB_PATH = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        "..",
        "data",
        "wips.db"
    )
)
DASHBOARD_VERSION = "1.0.0"


# ─────────────────────────────────────────
# DB Helper
# ─────────────────────────────────────────

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def fmt_ts(ts):
    """Convert Unix timestamp to human-readable string."""
    if ts is None:
        return "N/A"
    try:
        return datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return "N/A"


app.jinja_env.globals["fmt_ts"] = fmt_ts


# ─────────────────────────────────────────
# Context processor - inject common data
# ─────────────────────────────────────────

@app.context_processor
def inject_globals():
    db = get_db()
    open_incidents = db.execute(
        "SELECT count(*) FROM incidents WHERE status='OPEN'"
    ).fetchone()[0]
    critical_active = db.execute(
        "SELECT count(*) FROM incidents WHERE severity='CRITICAL' AND status!='CLOSED'"
    ).fetchone()[0]
    db.close()
    return dict(
        open_incidents=open_incidents,
        critical_active=critical_active,
        now_ts=int(time.time()),
    )


# ─────────────────────────────────────────
# Routes - Dashboard
# ─────────────────────────────────────────

@app.route("/")
def dashboard():
    db = get_db()

    # KPIs
    total_alerts = db.execute("SELECT count(*) FROM alerts").fetchone()[0]
    total_incidents = db.execute("SELECT count(*) FROM incidents").fetchone()[0]
    critical_incidents = db.execute(
        "SELECT count(*) FROM incidents WHERE severity='CRITICAL'"
    ).fetchone()[0]
    open_incidents = db.execute(
        "SELECT count(*) FROM incidents WHERE status='OPEN'"
    ).fetchone()[0]
    total_aps = db.execute("SELECT count(*) FROM authorized_aps").fetchone()[0]
    total_mitigations = db.execute("SELECT count(*) FROM mitigation_actions").fetchone()[0]
    successful_mitigations = db.execute(
        "SELECT count(*) FROM mitigation_actions WHERE status='SUCCESS'"
    ).fetchone()[0]

    # Chart: alerts per hour (last 24h)
    alerts_per_hour = db.execute("""
        SELECT
            strftime('%H:00', datetime(timestamp, 'unixepoch', 'localtime')) as hour,
            count(*) as cnt
        FROM alerts
        WHERE timestamp >= strftime('%s','now','-24 hours')
        GROUP BY hour
        ORDER BY hour
    """).fetchall()

    # Chart: threats distribution
    threat_dist = db.execute("""
        SELECT threat_type, count(*) as cnt
        FROM alerts GROUP BY threat_type ORDER BY cnt DESC
    """).fetchall()

    # Chart: severity distribution
    severity_dist = db.execute("""
        SELECT severity, count(*) as cnt
        FROM alerts GROUP BY severity ORDER BY cnt DESC
    """).fetchall()

    # Chart: top incidents by occurrences
    top_incidents = db.execute("""
        SELECT threat_type, sum(occurrences) as total
        FROM incidents GROUP BY threat_type ORDER BY total DESC LIMIT 8
    """).fetchall()

    # Recent alerts
    recent_alerts = db.execute("""
        SELECT * FROM alerts ORDER BY timestamp DESC LIMIT 8
    """).fetchall()

    # Recent incidents
    recent_incidents = db.execute("""
        SELECT * FROM incidents ORDER BY last_seen DESC LIMIT 6
    """).fetchall()

    db.close()

    return render_template(
        "dashboard.html",
        total_alerts=total_alerts,
        total_incidents=total_incidents,
        critical_incidents=critical_incidents,
        open_count=open_incidents,
        total_aps=total_aps,
        total_mitigations=total_mitigations,
        successful_mitigations=successful_mitigations,
        alerts_per_hour=[dict(r) for r in alerts_per_hour],
        threat_dist=[dict(r) for r in threat_dist],
        severity_dist=[dict(r) for r in severity_dist],
        top_incidents=[dict(r) for r in top_incidents],
        recent_alerts=list(recent_alerts),
        recent_incidents=list(recent_incidents),
    )


# ─────────────────────────────────────────
# Routes - Incidents
# ─────────────────────────────────────────

@app.route("/incidents")
def incidents():
    db = get_db()
    search = request.args.get("search", "")
    sev_filter = request.args.get("severity", "")
    status_filter = request.args.get("status", "")
    sort_col = request.args.get("sort", "last_seen")
    sort_dir = request.args.get("dir", "desc")
    page = int(request.args.get("page", 1))
    per_page = 15

    allowed_cols = {"id", "threat_type", "severity", "source_mac", "occurrences", "first_seen", "last_seen", "status"}
    if sort_col not in allowed_cols:
        sort_col = "last_seen"
    if sort_dir not in ("asc", "desc"):
        sort_dir = "desc"

    where_clauses = []
    params = []
    if search:
        where_clauses.append("(threat_type LIKE ? OR source_mac LIKE ?)")
        params += [f"%{search}%", f"%{search}%"]
    if sev_filter:
        where_clauses.append("severity = ?")
        params.append(sev_filter)
    if status_filter:
        where_clauses.append("status = ?")
        params.append(status_filter)

    where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""

    total = db.execute(f"SELECT count(*) FROM incidents {where_sql}", params).fetchone()[0]
    offset = (page - 1) * per_page
    rows = db.execute(
        f"SELECT * FROM incidents {where_sql} ORDER BY {sort_col} {sort_dir} LIMIT ? OFFSET ?",
        params + [per_page, offset],
    ).fetchall()

    db.close()

    total_pages = max(1, (total + per_page - 1) // per_page)
    return render_template(
        "incidents.html",
        incidents=rows,
        search=search,
        sev_filter=sev_filter,
        status_filter=status_filter,
        sort_col=sort_col,
        sort_dir=sort_dir,
        page=page,
        total_pages=total_pages,
        total=total,
    )


@app.route("/incidents/<int:incident_id>")
def incident_detail(incident_id):
    db = get_db()
    incident = db.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
    if not incident:
        db.close()
        flash("Incident introuvable.", "danger")
        return redirect(url_for("incidents"))

    related_alerts = db.execute(
        "SELECT * FROM alerts WHERE threat_type=? AND source_mac=? ORDER BY timestamp DESC",
        (incident["threat_type"], incident["source_mac"]),
    ).fetchall()

    related_mitigations = db.execute(
        "SELECT * FROM mitigation_actions WHERE threat_type=? AND source_mac=? ORDER BY timestamp DESC",
        (incident["threat_type"], incident["source_mac"]),
    ).fetchall()

    db.close()
    return render_template(
        "incident_detail.html",
        incident=incident,
        related_alerts=related_alerts,
        related_mitigations=related_mitigations,
    )


# ─────────────────────────────────────────
# Routes - Alerts
# ─────────────────────────────────────────

@app.route("/alerts")
def alerts():
    db = get_db()
    search = request.args.get("search", "")
    sev_filter = request.args.get("severity", "")
    threat_filter = request.args.get("threat_type", "")
    page = int(request.args.get("page", 1))
    per_page = 20

    where_clauses = []
    params = []
    if search:
        where_clauses.append("(alert_name LIKE ? OR source_mac LIKE ? OR description LIKE ?)")
        params += [f"%{search}%", f"%{search}%", f"%{search}%"]
    if sev_filter:
        where_clauses.append("severity = ?")
        params.append(sev_filter)
    if threat_filter:
        where_clauses.append("threat_type = ?")
        params.append(threat_filter)

    where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""
    total = db.execute(f"SELECT count(*) FROM alerts {where_sql}", params).fetchone()[0]
    offset = (page - 1) * per_page
    rows = db.execute(
        f"SELECT * FROM alerts {where_sql} ORDER BY timestamp DESC LIMIT ? OFFSET ?",
        params + [per_page, offset],
    ).fetchall()

    threat_types = [r[0] for r in db.execute("SELECT DISTINCT threat_type FROM alerts ORDER BY threat_type").fetchall()]
    db.close()

    total_pages = max(1, (total + per_page - 1) // per_page)
    return render_template(
        "alerts.html",
        alerts=rows,
        search=search,
        sev_filter=sev_filter,
        threat_filter=threat_filter,
        threat_types=threat_types,
        page=page,
        total_pages=total_pages,
        total=total,
    )


# ─────────────────────────────────────────
# Routes - Mitigations
# ─────────────────────────────────────────

@app.route("/mitigations")
def mitigations():
    db = get_db()
    search = request.args.get("search", "")
    status_filter = request.args.get("status", "")
    page = int(request.args.get("page", 1))
    per_page = 20

    where_clauses = []
    params = []
    if search:
        where_clauses.append("(threat_type LIKE ? OR source_mac LIKE ? OR action LIKE ?)")
        params += [f"%{search}%", f"%{search}%", f"%{search}%"]
    if status_filter:
        where_clauses.append("status = ?")
        params.append(status_filter)

    where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""
    total = db.execute(f"SELECT count(*) FROM mitigation_actions {where_sql}", params).fetchone()[0]
    offset = (page - 1) * per_page
    rows = db.execute(
        f"SELECT * FROM mitigation_actions {where_sql} ORDER BY timestamp DESC LIMIT ? OFFSET ?",
        params + [per_page, offset],
    ).fetchall()

    # Stats
    stats = {r["status"]: r["cnt"] for r in db.execute(
        "SELECT status, count(*) as cnt FROM mitigation_actions GROUP BY status"
    ).fetchall()}
    db.close()

    total_pages = max(1, (total + per_page - 1) // per_page)
    return render_template(
        "mitigations.html",
        mitigations=rows,
        search=search,
        status_filter=status_filter,
        page=page,
        total_pages=total_pages,
        total=total,
        stats=stats,
    )


# ─────────────────────────────────────────
# Routes - Authorized APs (CRUD)
# ─────────────────────────────────────────

@app.route("/authorized_aps")
def authorized_aps():
    db = get_db()
    search = request.args.get("search", "")
    where_sql = ""
    params = []
    if search:
        where_sql = "WHERE ssid LIKE ? OR bssid LIKE ? OR location LIKE ?"
        params = [f"%{search}%", f"%{search}%", f"%{search}%"]
    aps = db.execute(f"SELECT * FROM authorized_aps {where_sql} ORDER BY id", params).fetchall()
    db.close()
    return render_template("authorized_aps.html", aps=aps, search=search)


@app.route("/authorized_aps/add", methods=["POST"])
def add_ap():
    ssid = request.form.get("ssid", "").strip()
    bssid = request.form.get("bssid", "").strip().upper()
    location = request.form.get("location", "").strip()
    if not ssid or not bssid:
        flash("SSID et BSSID sont requis.", "danger")
        return redirect(url_for("authorized_aps"))
    db = get_db()
    db.execute("INSERT INTO authorized_aps (ssid, bssid, location) VALUES (?,?,?)", (ssid, bssid, location))
    db.commit()
    db.close()
    flash(f"AP '{ssid}' ajouté avec succès.", "success")
    return redirect(url_for("authorized_aps"))


@app.route("/authorized_aps/edit/<int:ap_id>", methods=["POST"])
def edit_ap(ap_id):
    ssid = request.form.get("ssid", "").strip()
    bssid = request.form.get("bssid", "").strip().upper()
    location = request.form.get("location", "").strip()
    if not ssid or not bssid:
        flash("SSID et BSSID sont requis.", "danger")
        return redirect(url_for("authorized_aps"))
    db = get_db()
    db.execute("UPDATE authorized_aps SET ssid=?, bssid=?, location=? WHERE id=?", (ssid, bssid, location, ap_id))
    db.commit()
    db.close()
    flash(f"AP #{ap_id} mis à jour.", "success")
    return redirect(url_for("authorized_aps"))


@app.route("/authorized_aps/delete/<int:ap_id>", methods=["POST"])
def delete_ap(ap_id):
    db = get_db()
    db.execute("DELETE FROM authorized_aps WHERE id=?", (ap_id,))
    db.commit()
    db.close()
    flash(f"AP #{ap_id} supprimé.", "warning")
    return redirect(url_for("authorized_aps"))


# ─────────────────────────────────────────
# Routes - Settings
# ─────────────────────────────────────────

@app.route("/settings")
def settings():
    db = get_db()
    counts = {
        "alerts": db.execute("SELECT count(*) FROM alerts").fetchone()[0],
        "incidents": db.execute("SELECT count(*) FROM incidents").fetchone()[0],
        "mitigation_actions": db.execute("SELECT count(*) FROM mitigation_actions").fetchone()[0],
        "authorized_aps": db.execute("SELECT count(*) FROM authorized_aps").fetchone()[0],
    }
    db.close()
    db_size = os.path.getsize(DB_PATH) if os.path.exists(DB_PATH) else 0
    return render_template(
        "settings.html",
        flask_version=flask.__version__,
        dashboard_version=DASHBOARD_VERSION,
        db_path=os.path.abspath(DB_PATH),
        db_size=db_size,
        counts=counts,
    )


# ─────────────────────────────────────────
# API REST
# ─────────────────────────────────────────

@app.route("/api/stats")
def api_stats():
    db = get_db()
    data = {
        "total_alerts": db.execute("SELECT count(*) FROM alerts").fetchone()[0],
        "total_incidents": db.execute("SELECT count(*) FROM incidents").fetchone()[0],
        "critical_incidents": db.execute("SELECT count(*) FROM incidents WHERE severity='CRITICAL'").fetchone()[0],
        "open_incidents": db.execute("SELECT count(*) FROM incidents WHERE status='OPEN'").fetchone()[0],
        "investigating": db.execute("SELECT count(*) FROM incidents WHERE status='INVESTIGATING'").fetchone()[0],
        "total_aps": db.execute("SELECT count(*) FROM authorized_aps").fetchone()[0],
        "total_mitigations": db.execute("SELECT count(*) FROM mitigation_actions").fetchone()[0],
        "successful_mitigations": db.execute("SELECT count(*) FROM mitigation_actions WHERE status='SUCCESS'").fetchone()[0],
        "alerts_last_hour": db.execute(
            "SELECT count(*) FROM alerts WHERE timestamp >= strftime('%s','now','-1 hour')"
        ).fetchone()[0],
        "threat_dist": [dict(r) for r in db.execute(
            "SELECT threat_type, count(*) as cnt FROM alerts GROUP BY threat_type"
        ).fetchall()],
        "severity_dist": [dict(r) for r in db.execute(
            "SELECT severity, count(*) as cnt FROM alerts GROUP BY severity"
        ).fetchall()],
        "alerts_per_hour": [dict(r) for r in db.execute("""
            SELECT strftime('%H:00', datetime(timestamp,'unixepoch','localtime')) as hour,
                   count(*) as cnt FROM alerts
            WHERE timestamp >= strftime('%s','now','-24 hours')
            GROUP BY hour ORDER BY hour
        """).fetchall()],
        "timestamp": int(time.time()),
    }
    db.close()
    return jsonify(data)


@app.route("/api/incidents")
def api_incidents():
    db = get_db()
    limit = min(int(request.args.get("limit", 50)), 500)
    status = request.args.get("status", "")
    where = "WHERE status=?" if status else ""
    params = [status] if status else []
    rows = db.execute(
        f"SELECT * FROM incidents {where} ORDER BY last_seen DESC LIMIT ?",
        params + [limit]
    ).fetchall()
    db.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/alerts")
def api_alerts():
    db = get_db()
    limit = min(int(request.args.get("limit", 50)), 500)
    rows = db.execute("SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ?", (limit,)).fetchall()
    db.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/mitigations")
def api_mitigations():
    db = get_db()
    limit = min(int(request.args.get("limit", 50)), 500)
    rows = db.execute(
        "SELECT * FROM mitigation_actions ORDER BY timestamp DESC LIMIT ?", (limit,)
    ).fetchall()
    db.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/authorized_aps")
def api_authorized_aps():
    db = get_db()
    rows = db.execute("SELECT * FROM authorized_aps ORDER BY id").fetchall()
    db.close()
    return jsonify([dict(r) for r in rows])


# ─────────────────────────────────────────
# Run
# ─────────────────────────────────────────

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
