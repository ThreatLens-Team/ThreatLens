"""Authenticated, client-scoped read-only persisted detection summaries.

No raw identities, HMAC tokens, AI payloads or MITRE IDs are returned.
"""
from fastapi import APIRouter, Depends, HTTPException, Query
from auth.routes import get_current_user
from client_events import get_authorized_client
from detection_store import DB_FILE, counts, initialize, list_detections, db_connect

router = APIRouter(prefix='/api/clients', tags=['Security Detections'])



def event_findings_for_client(client_id, detections):
    """Return privacy-safe detection findings keyed by stable IAM event ID."""
    ids = list(dict.fromkeys(
        item["detection_id"] for item in detections
    ))

    if not ids:
        return {}

    placeholders = ",".join("?" for _ in ids)

    query = f"""
        SELECT
            e.event_id,
            d.detection_type,
            d.severity,
            d.explanation
        FROM threat_detection_evidence e
        JOIN threat_detections d
          ON d.detection_id = e.detection_id
        JOIN iam_event_records r
          ON r.event_id = e.event_id
         AND r.client_id = d.client_id
        WHERE d.client_id = ?
          AND d.detection_id IN ({placeholders})
    """

    rankings = {
        "UNKNOWN": 0,
        "LOW": 1,
        "MEDIUM": 2,
        "HIGH": 3,
        "CRITICAL": 4,
    }

    findings = {}

    with db_connect(DB_FILE) as connection:
        rows = connection.execute(
            query, (client_id, *ids)
        ).fetchall()

    for row in rows:
        event_id = row["event_id"]
        severity = str(row["severity"]).upper()

        entry = findings.setdefault(
            event_id,
            {"severity": "UNKNOWN", "detections": []}
        )

        entry["detections"].append({
            "type": row["detection_type"],
            "severity": severity,
            "explanation": row["explanation"],
        })

        if rankings.get(severity, 0) > rankings.get(
            entry["severity"], 0
        ):
            entry["severity"] = severity

    return findings


@router.get('/{client_id}/detections')
def persisted_detections(client_id: int, user=Depends(get_current_user)):
    get_authorized_client(client_id, user)
    initialize(DB_FILE)
    detections = list_detections(client_id)
    return {
        'client_id': client_id,
        'source': 'persisted_splunk',
        'statistics': counts(client_id),
        'detections': detections,
        'event_findings': event_findings_for_client(client_id, detections),
    }


@router.get('/{client_id}/detections/{detection_id}/evidence')
def get_detection_evidence(
    client_id: int,
    detection_id: str,
    limit: int = Query(default=200, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    user=Depends(get_current_user),
):
    """Retrieve client-authorized evidence for one detection."""

    get_authorized_client(client_id, user)

    initialize(DB_FILE)

    with db_connect(DB_FILE) as db:
        detection = db.execute(
            """
            SELECT detection_id, detection_type,
                   severity, explanation
            FROM threat_detections
            WHERE client_id = ? AND detection_id = ?
            """,
            (client_id, detection_id),
        ).fetchone()

        if detection is None:
            raise HTTPException(
                status_code=404,
                detail="Detection not found for this client",
            )

        evidence_query = """
            FROM threat_detection_evidence e
            JOIN iam_event_records r
              ON r.event_id = e.event_id
             AND r.client_id = ?
            WHERE e.detection_id = ?
        """

        total = db.execute(
            "SELECT COUNT(*) " + evidence_query,
            (client_id, detection_id),
        ).fetchone()[0]

        rows = db.execute(
            """
            SELECT r.event_id, r.event_type,
                   r.result, r.event_epoch
            """
            + evidence_query
            + """
            ORDER BY r.event_epoch, r.event_id
            LIMIT ? OFFSET ?
            """,
            (client_id, detection_id, limit, offset),
        ).fetchall()

    events = [dict(row) for row in rows]

    return {
        "client_id": client_id,
        "detection": dict(detection),
        "events": events,
        "total": total,
        "has_more": offset + len(events) < total,
    }
