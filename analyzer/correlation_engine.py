from database.database import (
    find_incident,
    create_incident,
    update_incident
)


def correlate(
        threat_type,
        source_mac,
        severity,
        timestamp):

    incident = find_incident(
        threat_type,
        source_mac
    )

    if incident:

        incident_id = incident[0]
        occurrences = incident[1]

        update_incident(
            incident_id,
            timestamp,
            occurrences
        )

        return False

    create_incident(
        threat_type,
        source_mac,
        severity,
        timestamp
    )

    return True