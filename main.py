from config import KISMET_WS_URL
import threading
import socket
from dashboard.app import app as dashboard_app

from collector.websocket_collector import (
    KismetCollector
)

from analyzer.alert_mapper import (
    map_alert
)

from analyzer.threat_classifier import (
    classify
)

from database.database import (
    init_db,
    save_alert,
    import_authorized_aps
)

from mitigation.wips_mitigation import execute_mitigation

from analyzer.correlation_engine import (
    correlate
)

from database.database import save_mitigation_action

from notifications.notifier import (
    notify_incident
)

def main():

    init_db()

    # Start the Flask dashboard in a background thread
    def _start_dashboard(host: str = "0.0.0.0", port: int = 5000):
        # Disable the reloader to avoid double-start in thread
        dashboard_app.run(host=host, port=port, debug=False, use_reloader=False)

    t = threading.Thread(target=_start_dashboard, daemon=True)
    t.start()

    # Print access information for the user
    try:
        local_ip = socket.gethostbyname(socket.gethostname())
    except Exception:
        local_ip = "127.0.0.1"

    print()
    print("Dashboard démarré → accessible à :")
    print(" - Local : http://127.0.0.1:5000")
    print(f" - Sur le réseau : http://{local_ip}:5000 (si accessible)")
    print()
    import_authorized_aps(
        "configs/authorized_aps.json"
    )

    collector = KismetCollector(
        KISMET_WS_URL
    )

    collector.connect()

    for alert in collector.receive():

        alert_name = alert.get(
            "kismet.alert.header",
            "UNKNOWN"
        )

        threat = map_alert(
            alert_name
        )

        severity = classify(
            threat
        )

        timestamp = alert.get(
            "kismet.alert.timestamp"
        )

        mac = alert.get(
            "kismet.alert.source_mac"
        )

        description = alert.get(
            "kismet.alert.text",
            ""
        )

        print()

        print(
            f"[{severity}] "
            f"{alert_name} -> {threat}"
        )

        print(description)

        save_alert(
            timestamp,
            alert_name,
            threat,
            severity,
            mac,
            description
        )

        new_incident = correlate(
            threat,
            mac,
            severity,
            timestamp
        )

        if new_incident:

            notify_incident(
                threat,
                severity,
                mac,
                description
            )

        action_result = execute_mitigation(threat, mac)

        save_mitigation_action(
            timestamp,
            threat,
            severity,
            mac,
            action_result,
            "SIMULATED"
        )


if __name__ == "__main__":
    main()