"""Add narrowly scoped Splunk source IP evidence to AI assessments."""

import ipaddress
import logging
from collections import Counter

from client_events import get_client_events
from detection_store import DB_FILE, db_connect

logger = logging.getLogger(__name__)

MAX_IP_GROUPS = 20


def summarize_source_ips(events, linked_event_ids):
    """Use only source IPs from the detection's linked events."""

    allowed = set(linked_event_ids)
    counts = Counter()
    matched = set()

    for event in events:
        if not isinstance(event, dict):
            continue

        event_id = event.get("id")

        if event_id not in allowed:
            continue

        raw_ip = event.get("source_ip")

        if not isinstance(raw_ip, str):
            continue

        try:
            if "%" in raw_ip:
                continue

            address = ipaddress.ip_address(raw_ip.strip())
        except ValueError:
            continue

        normalized = str(address)

        counts[normalized] += 1
        matched.add(event_id)

    observations = []

    for ip, count in sorted(
        counts.items(),
        key=lambda item: (-item[1], item[0])
    )[:MAX_IP_GROUPS]:

        parsed = ipaddress.ip_address(ip)

        if parsed.is_loopback:
            category = "loopback"
        elif parsed.is_global:
            category = "public"
        else:
            category = "non-public"

        observations.append({
            "source_ip": ip,
            "observed_event_count": count,
            "address_category": category,
        })

    return {
        "observations": observations,
        "matched_event_count": len(matched),
        "total_evidence_events": len(allowed),
        "omitted_ip_groups": max(
            0, len(counts) - MAX_IP_GROUPS
        ),
    }


def enrich_detection_ip_context(
    payload, client_id, detection_id, user
):
    """Retrieve source IPs from authorized, matching Splunk events."""

    with db_connect(DB_FILE) as db:
        rows = db.execute(
            """
            SELECT e.event_id
            FROM threat_detection_evidence e
            JOIN threat_detections d
              ON d.detection_id = e.detection_id
            JOIN iam_event_records r
              ON r.event_id = e.event_id
             AND r.client_id = d.client_id
            WHERE d.client_id = ?
              AND d.detection_id = ?
            """,
            (client_id, detection_id),
        ).fetchall()

    evidence_ids = {
        row["event_id"] for row in rows
    }

    context = dict(payload)

    result = {
        "observations": [],
        "matched_event_count": 0,
        "total_evidence_events": len(evidence_ids),
        "omitted_ip_groups": 0,
    }

    try:
        # This function enforces the existing client authorization
        # and fixed server-side Vet Clinic Splunk search.
        response = get_client_events(
            client_id=client_id,
            user=user,
        )

        if (
            isinstance(response, dict)
            and response.get("source") == "splunk"
            and isinstance(response.get("events"), list)
        ):
            result = summarize_source_ips(
                response["events"],
                evidence_ids,
            )

    except Exception as error:
        # IP enrichment must not cause the assessment to fail.
        # Never log actual IPs or raw security events.
        logger.warning(
            "Source IP enrichment unavailable: %s",
            type(error).__name__,
        )

    context["source_ip_observations"] = result["observations"]

    context["source_ip_coverage"] = {
        "matched_events": result["matched_event_count"],
        "total_detection_evidence_events":
            result["total_evidence_events"],
        "omitted_ip_groups": result["omitted_ip_groups"],
        "retrieval_scope": "authorized_recent_splunk_events",
    }

    limitations = [
        entry
        for entry in context.get("assessment_limitations", [])
        if not (
            isinstance(entry, str)
            and "No username, IP address, raw log" in entry
        )
    ]

    limitations.extend([
        "No usernames, passwords, authentication tokens, "
        "or complete raw log records are supplied.",
        "Source IPs are log observations and do not prove "
        "attacker identity or physical location.",
        "IP coverage may be incomplete because the client "
        "events API retrieves only its most recent 100 events.",
    ])

    context["assessment_limitations"] = limitations

    return context
