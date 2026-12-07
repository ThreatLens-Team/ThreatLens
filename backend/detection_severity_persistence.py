"""Persist evidence-bound AI severity advice without automatic overrides."""

from ai_severity_store import initialize_schema, record_review
from detection_store import DB_FILE, db_connect


def save_advisory_review(
    *,
    client_id,
    detection_id,
    case_id,
    generation_token,
    expected_evidence_digest,
    severity_review,
):
    with db_connect(DB_FILE) as conn:
        initialize_schema(conn)

        result = record_review(
            conn,
            client_id=client_id,
            detection_id=detection_id,
            case_id=case_id,
            generation_token=generation_token,
            expected_evidence_digest=expected_evidence_digest,
            recommended_severity=severity_review[
                "recommended_severity"
            ],
            confidence=severity_review["confidence"],
            reason=severity_review["reason"],
            server_verified_escalation=False,
        )

        if result["disposition"] == "applied":
            raise RuntimeError(
                "Automatic AI severity adjustment must remain disabled"
            )

        return result
