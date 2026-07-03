from notifications.notifier import (
    notify_incident
)

notify_incident(
    "EVIL_TWIN",
    "CRITICAL",
    "AA:BB:CC:DD:EE:FF",
    "Test notification Telegram"
)