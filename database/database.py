import sqlite3


DB_PATH = "data/wips.db"


def init_db():

    conn = sqlite3.connect(DB_PATH)

    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS alerts (

        id INTEGER PRIMARY KEY AUTOINCREMENT,

        timestamp TEXT,

        alert_name TEXT,

        threat_type TEXT,

        severity TEXT,

        mac TEXT,

        description TEXT
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS authorized_aps (

        id INTEGER PRIMARY KEY AUTOINCREMENT,

        ssid TEXT NOT NULL,

        bssid TEXT NOT NULL UNIQUE,

        location TEXT
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS mitigation_actions (

        id INTEGER PRIMARY KEY AUTOINCREMENT,

        timestamp TEXT,

        threat_type TEXT,

        severity TEXT,

        source_mac TEXT,

        action_taken TEXT,

        status TEXT
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS incidents (

        id INTEGER PRIMARY KEY AUTOINCREMENT,

        threat_type TEXT NOT NULL,

        source_mac TEXT NOT NULL,

        severity TEXT NOT NULL,

        first_seen TEXT,

        last_seen TEXT,

        occurrences INTEGER DEFAULT 1,

        status TEXT DEFAULT 'OPEN'
    )
    """)

    conn.commit()

    conn.close()


def save_alert(
        timestamp,
        alert_name,
        threat_type,
        severity,
        mac,
        description):

    conn = sqlite3.connect(DB_PATH)

    cursor = conn.cursor()

    cursor.execute(
        """
        INSERT INTO alerts (
            timestamp,
            alert_name,
            threat_type,
            severity,
            mac,
            description
        )
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            timestamp,
            alert_name,
            threat_type,
            severity,
            mac,
            description
        )
    )

    conn.commit()

    conn.close()

import json

def import_authorized_aps(json_file):

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    with open(json_file, "r") as f:
        aps = json.load(f)

    for ap in aps:

        cursor.execute("""
        INSERT OR IGNORE INTO authorized_aps
        (ssid, bssid, location)
        VALUES (?, ?, ?)
        """, (
            ap["ssid"],
            ap["bssid"],
            ap["location"]
        ))

    conn.commit()
    conn.close()


def load_authorized_aps():

    conn = sqlite3.connect(DB_PATH)

    cursor = conn.cursor()

    cursor.execute("""
    SELECT ssid, bssid
    FROM authorized_aps
    """)

    rows = cursor.fetchall()

    conn.close()

    return rows

def save_mitigation_action(
        timestamp,
        threat_type,
        severity,
        source_mac,
        action_taken,
        status):

    conn = sqlite3.connect(DB_PATH)

    cursor = conn.cursor()

    cursor.execute(
        """
        INSERT INTO mitigation_actions (
            timestamp,
            threat_type,
            severity,
            source_mac,
            action_taken,
            status
        )
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            timestamp,
            threat_type,
            severity,
            source_mac,
            action_taken,
            status
        )
    )

    conn.commit()
    conn.close()

def find_incident(threat_type, source_mac):

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT id, occurrences
        FROM incidents
        WHERE threat_type = ?
        AND source_mac = ?
        AND status = 'OPEN'
        """,
        (threat_type, source_mac)
    )

    result = cursor.fetchone()

    conn.close()

    return result

def create_incident(
        threat_type,
        source_mac,
        severity,
        timestamp):

    conn = sqlite3.connect(DB_PATH)

    cursor = conn.cursor()

    cursor.execute(
        """
        INSERT INTO incidents(
            threat_type,
            source_mac,
            severity,
            first_seen,
            last_seen,
            occurrences
        )
        VALUES (?, ?, ?, ?, ?, 1)
        """,
        (
            threat_type,
            source_mac,
            severity,
            timestamp,
            timestamp
        )
    )

    conn.commit()
    conn.close()

def update_incident(
        incident_id,
        timestamp,
        occurrences):

    conn = sqlite3.connect(DB_PATH)

    cursor = conn.cursor()

    cursor.execute(
        """
        UPDATE incidents
        SET
            last_seen = ?,
            occurrences = ?
        WHERE id = ?
        """,
        (
            timestamp,
            occurrences + 1,
            incident_id
        )
    )

    conn.commit()
    conn.close()

