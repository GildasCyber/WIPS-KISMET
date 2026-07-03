import time

ACTIVE_CONTAINMENTS = {}


def is_containment_active(mac):

    if mac not in ACTIVE_CONTAINMENTS:
        return False

    expiration = ACTIVE_CONTAINMENTS[mac]

    if time.time() > expiration:

        del ACTIVE_CONTAINMENTS[mac]

        return False

    return True


def register_containment(
    mac,
    duration=30
):

    ACTIVE_CONTAINMENTS[mac] = (
        time.time() + duration
    )


def unregister_containment(mac):

    if mac in ACTIVE_CONTAINMENTS:

        del ACTIVE_CONTAINMENTS[mac]