
import json
from typing import Literal

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    Request,
    Response,
)
from pydantic import BaseModel, Field

from auth.database import get_connection
from notification_queue import queue_assessment_notification
from auth.routes import check_request_origin
from admin_users import require_admin


router = APIRouter(
    prefix="/api/admin/assessments",
    tags=["Admin Assessment Reviews"],
)


class ApprovalRequest(BaseModel):
    feedback: str = Field(default="", max_length=5000)


class RevisionRequest(BaseModel):
    feedback: str = Field(min_length=1, max_length=5000)


def format_assessment(row):
    """Return only approved assessment listing fields."""
    try:
        event = json.loads(row["event_snapshot"]) if row["event_snapshot"] else {}
    except (ValueError, TypeError):
        event = {}

    if not isinstance(event, dict):
        event = {}

    return {
        "version_id": row["version_id"],
        "report_id": row["report_id"],
        "revision_number": row["revision_number"],
        "decision": row["decision"],
        "submitted_at": row["submitted_at"],
        "reviewed_at": row["reviewed_at"],
        "feedback": row["feedback"],
        "report_status": row["report_status"],
        "current_revision_number": row["current_revision_number"],
        "case_id": row["case_id"],
        "client_id": row["client_id"],
        "client_name": row["client_name"],
        "event_id": row["event_id"],
        "event": event,
        "case_status": row["case_status"],
        "analyst": row["owner_email"].split("@", 1)[0],
        "reviewer": (
            row["reviewer_email"].split("@", 1)[0]
            if row["reviewer_email"] else None
        ),
    }


def get_report_for_review(db, report_id):
    """Load a submitted report and its investigation case."""
    row = db.execute(
        """
        SELECT
            r.*,
            c.client_id,
            c.event_id,
            c.event_snapshot,
            c.status AS case_status,
            cl.name AS client_name,
            u.email AS owner_email
        FROM assessment_reports r
        JOIN investigation_cases c
            ON c.id = r.case_id
        JOIN clients cl
            ON cl.id = c.client_id
        JOIN users u
            ON u.id = c.user_id
        WHERE r.id = ?
        """,
        (report_id,),
    ).fetchone()

    if row is None or row["revision_number"] < 1:
        raise HTTPException(
            status_code=404,
            detail="Submitted assessment not found",
        )

    return row


def get_pending_version(db, report_id, revision_number):
    return db.execute(
        """
        SELECT *
        FROM assessment_report_versions
        WHERE report_id = ?
          AND revision_number = ?
          AND decision = 'pending'
        """,
        (report_id, revision_number),
    ).fetchone()


# List pending reports or historical review decisions.
@router.get("")
def list_assessments(
    response: Response,
    view: Literal["pending", "history"] = Query("pending"),
    admin=Depends(require_admin),
):
    if view == "pending":
        condition = """
            v.decision = 'pending'
            AND r.status = 'submitted'
            AND c.status = 'review'
            AND v.revision_number = r.revision_number
        """
    else:
        condition = """
            v.decision IN ('approved', 'needs_revision')
        """

    query = f"""
        SELECT
            v.id AS version_id,
            v.report_id,
            v.revision_number,
            v.decision,
            v.submitted_at,
            v.reviewed_at,
            v.feedback,
            r.status AS report_status,
            r.revision_number AS current_revision_number,
            r.case_id,
            c.client_id,
            c.event_id,
            c.event_snapshot,
            c.status AS case_status,
            cl.name AS client_name,
            u.email AS owner_email,
            reviewer.email AS reviewer_email
        FROM assessment_report_versions v
        JOIN assessment_reports r
            ON r.id = v.report_id
        JOIN investigation_cases c
            ON c.id = r.case_id
        JOIN clients cl
            ON cl.id = c.client_id
        JOIN users u
            ON u.id = c.user_id
        LEFT JOIN users reviewer
            ON reviewer.id = v.reviewer_id
        WHERE {condition}
        ORDER BY v.submitted_at DESC, v.id DESC
    """

    with get_connection() as db:
        rows = db.execute(query).fetchall()

    response.headers["Cache-Control"] = "no-store"

    return {
        "status": "ok",
        "view": view,
        "count": len(rows),
        "assessments": [
            format_assessment(row) for row in rows
        ],
    }


# Retrieve an assessment and all its submitted revisions.
@router.get("/{report_id}")
def get_assessment_details(
    report_id: int,
    response: Response,
    admin=Depends(require_admin),
):
    with get_connection() as db:
        report = get_report_for_review(db, report_id)

        versions = db.execute(
            """
            SELECT
                v.*,
                submitter.email AS submitter_email,
                reviewer.email AS reviewer_email
            FROM assessment_report_versions v
            LEFT JOIN users submitter
                ON submitter.id = v.submitted_by
            LEFT JOIN users reviewer
                ON reviewer.id = v.reviewer_id
            WHERE v.report_id = ?
            ORDER BY v.revision_number DESC
            """,
            (report_id,),
        ).fetchall()

    try:
        event = (
            json.loads(report["event_snapshot"])
            if report["event_snapshot"] else {}
        )
    except (ValueError, TypeError):
        event = {}

    if not isinstance(event, dict):
        event = {}

    report_data = {
        "id": report["id"],
        "case_id": report["case_id"],
        "client_id": report["client_id"],
        "client_name": report["client_name"],
        "event_id": report["event_id"],
        "event": event,
        "case_status": report["case_status"],
        "analyst": report["owner_email"].split("@", 1)[0],
        "draft_assessment": report["draft_assessment"],
        "draft_findings": report["draft_findings"],
        "draft_recommendations": report["draft_recommendations"],
        "analyst_notes": report["analyst_notes"],
        "status": report["status"],
        "revision_number": report["revision_number"],
        "created_at": report["created_at"],
        "updated_at": report["updated_at"],
    }

    version_data = []

    for version in versions:
        version_data.append({
            "id": version["id"],
            "report_id": version["report_id"],
            "revision_number": version["revision_number"],
            "submitted_assessment": version["submitted_assessment"],
            "submitted_findings": version["submitted_findings"],
            "submitted_recommendations": version["submitted_recommendations"],
            "submitted_notes": version["submitted_notes"],
            "ai_result_snapshot": version["ai_result_snapshot"],
            "submitted_at": version["submitted_at"],
            "decision": version["decision"],
            "reviewed_at": version["reviewed_at"],
            "feedback": version["feedback"],
            "submitted_by_name": (
                version["submitter_email"].split("@", 1)[0]
                if version["submitter_email"] else None
            ),
            "reviewer": (
                version["reviewer_email"].split("@", 1)[0]
                if version["reviewer_email"] else None
            ),
        })

    response.headers["Cache-Control"] = "no-store"

    return {
        "status": "ok",
        "report": report_data,
        "versions": version_data,
    }


# Approve the currently submitted assessment.
@router.post("/{report_id}/approve")
def approve_assessment(
    report_id: int,
    request: Request,
    response: Response,
    payload: ApprovalRequest | None = None,
    admin=Depends(require_admin),
):
    check_request_origin(request)

    feedback = payload.feedback.strip() if payload else ""

    with get_connection() as db:
        db.execute("BEGIN IMMEDIATE")

        report = get_report_for_review(db, report_id)

        if (
            report["status"] != "submitted"
            or report["case_status"] != "review"
        ):
            raise HTTPException(
                status_code=409,
                detail="Assessment is not awaiting review",
            )

        version = get_pending_version(
            db, report_id, report["revision_number"]
        )

        if version is None:
            raise HTTPException(
                status_code=409,
                detail="No pending assessment version found",
            )

        db.execute(
            """
            UPDATE assessment_report_versions
            SET decision = 'approved',
                reviewer_id = ?,
                reviewed_at = CURRENT_TIMESTAMP,
                feedback = ?
            WHERE id = ?
              AND decision = 'pending'
            """,
            (admin["id"], feedback, version["id"]),
        )

        db.execute(
            """
            UPDATE assessment_reports
            SET status = 'approved',
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (report_id,),
        )

        db.execute(
            """
            UPDATE investigation_cases
            SET status = 'verified',
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (report["case_id"],),
        )

        # Queue notification for the assigned analyst.
        queue_assessment_notification(
            db,
            report_id,
            report["revision_number"],
            "assessment_approved",
        )

        db.commit()

    response.headers["Cache-Control"] = "no-store"

    return {
        "status": "ok",
        "message": "Assessment approved",
        "report_id": report_id,
        "revision_number": report["revision_number"],
        "report_status": "approved",
        "case_status": "verified",
    }


# Return the assessment to its analyst with feedback.
@router.post("/{report_id}/request-revision")
def request_assessment_revision(
    report_id: int,
    payload: RevisionRequest,
    request: Request,
    response: Response,
    admin=Depends(require_admin),
):
    check_request_origin(request)

    feedback = payload.feedback.strip()

    if not feedback:
        raise HTTPException(
            status_code=422,
            detail="Revision feedback is required",
        )

    with get_connection() as db:
        db.execute("BEGIN IMMEDIATE")

        report = get_report_for_review(db, report_id)

        if (
            report["status"] != "submitted"
            or report["case_status"] != "review"
        ):
            raise HTTPException(
                status_code=409,
                detail="Assessment is not awaiting review",
            )

        version = get_pending_version(
            db, report_id, report["revision_number"]
        )

        if version is None:
            raise HTTPException(
                status_code=409,
                detail="No pending assessment version found",
            )

        db.execute(
            """
            UPDATE assessment_report_versions
            SET decision = 'needs_revision',
                reviewer_id = ?,
                reviewed_at = CURRENT_TIMESTAMP,
                feedback = ?
            WHERE id = ?
              AND decision = 'pending'
            """,
            (admin["id"], feedback, version["id"]),
        )

        db.execute(
            """
            UPDATE assessment_reports
            SET status = 'needs_revision',
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (report_id,),
        )

        db.execute(
            """
            UPDATE investigation_cases
            SET status = 'investigating',
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (report["case_id"],),
        )

        # Queue notification for the assigned analyst.
        queue_assessment_notification(
            db,
            report_id,
            report["revision_number"],
            "revision_requested",
        )

        db.commit()

    response.headers["Cache-Control"] = "no-store"

    return {
        "status": "ok",
        "message": "Assessment returned for revision",
        "report_id": report_id,
        "revision_number": report["revision_number"],
        "report_status": "needs_revision",
        "case_status": "investigating",
        "feedback": feedback,
    }

