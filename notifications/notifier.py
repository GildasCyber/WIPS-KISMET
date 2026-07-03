from notifications.telegram_notifier import (
    send_telegram_message
)

def notify_incident(
    threat,
    severity,
    mac,
    description
):

    message = (
        f"🚨 WIPS ALERT\n\n"
        f"Threat: {threat}\n"
        f"Severity: {severity}\n"
        f"MAC: {mac}\n\n"
        f"{description}"
    )

    send_telegram_message(message)