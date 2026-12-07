
"""Client-authorized investigation creation from rule detections."""

import hashlib
import json

from fastapi import APIRouter, Depends, HTTPException, Request, Response

from auth.database import get_connection
from auth.routes import get_current_user, check_request_origin
from client_events import get_authorized_client
from client_cases import format_case
from detection_store import DB_FILE, initialize, db_connect

router = APIRouter(prefix="/api/clients", tags=["Detection Cases"])


@router.post("/{client_id}/detections/{detection_id}/cases")
def open_detection_case(
    client_id: int,
    detection_id: str,
    request: Request,
    response: Response,
    user=Depends(get_current_user),
):
    check_request_origin(request)
    get_authorized_client(client_id, user)

    if user["role"] != "analyst":
        raise HTTPException(
            status_code=403,
            detail="Only assigned analysts may open investigations",
        )

    if not detection_id or len(detection_id) > 128:
        raise HTTPException(status_code=422, detail="Invalid detection ID")

    initialize(DB_FILE)

    with db_connect(DB_FILE) as store:
        detection = store.execute(
            """
            SELECT detection_id, detection_type,
                   severity, explanation, updated_at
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

        if detection["detection_type"] == "AI_SUSPICIOUS_ACTIVITY":
            raise HTTPException(
                status_code=409,
                detail="Preliminary AI findings are not rule-based attack alerts",
            )

        evidence_count = store.execute(
            """
            SELECT COUNT(*)
            FROM threat_detection_evidence e
            JOIN iam_event_records r
              ON r.event_id = e.event_id
             AND r.client_id = ?
            WHERE e.detection_id = ?
            """,
            (client_id, detection_id),
        ).fetchone()[0]

    if evidence_count == 0:
        raise HTTPException(
            status_code=409,
            detail="Detection has no verified supporting event references",
        )

    # Compatibility identifier for the existing event_id column.
    # This is NOT a raw Splunk event identifier.
    legacy_reference = (
        "DET-" + hashlib.sha256(
            detection_id.encode("utf-8")
        ).hexdigest()[:24]
    )

    snapshot = {
        "id": legacy_reference,
        "record_kind": "detection",
        "detection_id": detection_id,
        "event_type": detection["detection_type"],
        "risk_level": detection["severity"].lower(),
        "description": detection["explanation"],
        "timestamp": detection["updated_at"],
        "status": "DETECTED",
        "evidence_count": evidence_count,
    }

    with get_connection() as db:
        cursor = db.execute(
            """
            INSERT INTO investigation_cases
                (
                    user_id, client_id, event_id,
                    detection_id, event_snapshot, status
                )
            VALUES (?, ?, ?, ?, ?, 'investigating')
            ON CONFLICT(client_id, event_id) DO NOTHING
            """,
            (
                user["id"], client_id, legacy_reference,
                detection_id, json.dumps(snapshot),
            ),
        )

        created = cursor.rowcount == 1

        row = db.execute(
            """
            SELECT
                c.id,
                c.user_id,
                c.client_id,
                c.event_id,
                c.detection_id,
                c.event_snapshot,
                c.status,
                c.ai_result,
                c.ai_state,
                c.ai_updated_at,
                c.created_at,
                c.updated_at,
                u.email AS owner_email
            FROM investigation_cases c
            JOIN users u ON u.id = c.user_id
            WHERE c.client_id = ? AND c.detection_id = ?
            """,
            (client_id, detection_id),
        ).fetchone()

    if row is None:
        raise HTTPException(
            status_code=409,
            detail="Unable to retrieve detection investigation",
        )

    response.headers["Cache-Control"] = "no-store"

    return {
        "status": "ok",
        "created": created,
        "case": format_case(row, user["id"], user["role"]),
    }
