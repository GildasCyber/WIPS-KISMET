from database.database import (
    load_authorized_aps
)

AUTHORIZED_APS = load_authorized_aps()


def is_authorized_bssid(bssid):

    for _, authorized_bssid in AUTHORIZED_APS:

        if authorized_bssid.upper() == bssid.upper():
            return True

    return False