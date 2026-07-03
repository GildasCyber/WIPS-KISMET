THREAT_LEVELS = {

    "EVIL_TWIN": "CRITICAL",

    "KARMA_ATTACK": "CRITICAL",

    "DEAUTH_ATTACK": "HIGH",

    "WPA_DOWNGRADE": "HIGH",

    "KRACK_ATTACK": "HIGH",

    "WPS_BRUTEFORCE": "HIGH",

    "DHCP_SPOOF": "MEDIUM",

    "SUSPICIOUS_AP": "MEDIUM",

    "UNKNOWN": "LOW"
}


def classify(threat):

    return THREAT_LEVELS.get(
        threat,
        "LOW"
    )