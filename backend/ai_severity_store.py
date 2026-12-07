"""Evidence-bound AI severity reviews.

Rule-based detection severity is never overwritten.
The schema is installed only when explicitly requested.
"""

import hashlib
import json
import re

RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}


def initialize_schema(conn):
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS ai_severity_reviews (
            review_id INTEGER PRIMARY KEY AUTOINCREMENT,
            client_id INTEGER NOT NULL,
            detection_id TEXT NOT NULL,
            case_id INTEGER NOT NULL,
            generation_digest TEXT NOT NULL,
            original_severity TEXT NOT NULL
                CHECK(original_severity IN ('LOW','MEDIUM','HIGH')),
            recommended_severity TEXT NOT NULL
                CHECK(recommended_severity IN ('LOW','MEDIUM','HIGH')),
            confidence TEXT NOT NULL
                CHECK(confidence IN ('LOW','MEDIUM','HIGH')),
            reason TEXT NOT NULL,
            evidence_digest TEXT NOT NULL,
            disposition TEXT NOT NULL
                CHECK(disposition IN (
                    'applied',
                    'advisory',
                    'pending_approval',
                    'unchanged'
                )),
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(client_id, detection_id, generation_digest)
        );

        CREATE INDEX IF NOT EXISTS
            idx_ai_severity_reviews_client_detection
        ON ai_severity_reviews(
            client_id, detection_id, review_id
        );
    """)


def _as_dict(cursor, row):
    return {
        column[0]: row[i]
        for i, column in enumerate(cursor.description)
    }


def evidence_snapshot(conn, client_id, detection_id):
    cursor = conn.execute("""
        SELECT detection_type, severity, explanation
        FROM threat_detections
        WHERE client_id = ? AND detection_id = ?
    """, (client_id, detection_id))

    row = cursor.fetchone()

    if row is None:
        raise ValueError("Detection not found for authorized client")

    detection = _as_dict(cursor, row)

    if detection["detection_type"] == "AI_SUSPICIOUS_ACTIVITY":
        raise ValueError(
            "Preliminary findings cannot receive severity overrides"
        )

    if detection["severity"] not in RANK:
        raise ValueError("Invalid original severity")

    cursor = conn.execute("""
        SELECT
            r.event_id,
            r.event_type,
            r.result,
            r.event_epoch,
            r.account_token,
            r.source_token,
            r.privilege,
            r.geo_country,
            r.geo_status
        FROM threat_detection_evidence e
        JOIN iam_event_records r
            ON r.event_id = e.event_id
        WHERE e.detection_id = ?
          AND r.client_id = ?
        ORDER BY r.event_id
    """, (detection_id, client_id))

    events = [
        _as_dict(cursor, row)
        for row in cursor.fetchall()
    ]

    if not events:
        raise ValueError("No supporting detection evidence")

    expected_count = conn.execute("""
        SELECT COUNT(*)
        FROM threat_detection_evidence
        WHERE detection_id = ?
    """, (detection_id,)).fetchone()[0]

    if len(events) != expected_count:
        raise ValueError("Incomplete correlated evidence")

    fingerprint_input = {
        "client_id": client_id,
        "detection_id": detection_id,
        "detection": detection,
        "evidence": events,
    }

    digest = hashlib.sha256(
        json.dumps(
            fingerprint_input,
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    ).hexdigest()

    return {
        "original_severity": detection["severity"],
        "evidence_digest": digest,
    }


def record_review(
    conn,
    *,
    client_id,
    detection_id,
    case_id,
    generation_token,
    expected_evidence_digest,
    recommended_severity,
    confidence,
    reason,
    server_verified_escalation=False,
):
    """Call inside a write transaction after server-side validation."""

    if not isinstance(case_id, int) or case_id <= 0:
        raise ValueError("Invalid investigation case")

    if (
        not isinstance(generation_token, str)
        or not re.fullmatch(r"[0-9a-f]{32}", generation_token)
    ):
        raise ValueError("Invalid generation token")

    if recommended_severity not in RANK or confidence not in RANK:
        raise ValueError("Invalid AI severity recommendation")

    if (
        not isinstance(reason, str)
        or not 20 <= len(reason.strip()) <= 1500
    ):
        raise ValueError("Invalid AI justification")

    if (
        not isinstance(expected_evidence_digest, str)
        or not re.fullmatch(
            r"[0-9a-f]{64}",
            expected_evidence_digest,
        )
    ):
        raise ValueError("Invalid evidence fingerprint")

    current = evidence_snapshot(
        conn, client_id, detection_id
    )

    if current["evidence_digest"] != expected_evidence_digest:
        raise ValueError(
            "Detection evidence changed; AI review is stale"
        )

    original = current["original_severity"]

    if RANK[recommended_severity] < RANK[original]:
        disposition = "pending_approval"
    elif recommended_severity == original:
        disposition = "unchanged"
    elif (
        confidence == "HIGH"
        and server_verified_escalation is True
    ):
        disposition = "applied"
    else:
        disposition = "advisory"

    generation_digest = hashlib.sha256(
        generation_token.encode()
    ).hexdigest()

    cursor = conn.execute("""
        INSERT INTO ai_severity_reviews (
            client_id,
            detection_id,
            case_id,
            generation_digest,
            original_severity,
            recommended_severity,
            confidence,
            reason,
            evidence_digest,
            disposition
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        client_id,
        detection_id,
        case_id,
        generation_digest,
        original,
        recommended_severity,
        confidence,
        reason.strip(),
        expected_evidence_digest,
        disposition,
    ))

    return {
        "review_id": cursor.lastrowid,
        "original_severity": original,
        "recommended_severity": recommended_severity,
        "disposition": disposition,
    }


def effective_severity(conn, client_id, detection_id):
    current = evidence_snapshot(
        conn, client_id, detection_id
    )

    original = current["original_severity"]

    result = {
        "original_severity": original,
        "effective_severity": original,
        "ai_adjusted": False,
        "ai_review_status": "none",
    }

    cursor = conn.execute("""
        SELECT
            original_severity,
            recommended_severity,
            evidence_digest,
            disposition
        FROM ai_severity_reviews
        WHERE client_id = ?
          AND detection_id = ?
        ORDER BY review_id DESC
        LIMIT 1
    """, (client_id, detection_id))

    row = cursor.fetchone()

    if row is None:
        return result

    review = _as_dict(cursor, row)

    if (
        review["evidence_digest"] != current["evidence_digest"]
        or review["original_severity"] != original
    ):
        result["ai_review_status"] = "stale"
        return result

    result["ai_review_status"] = review["disposition"]

    if (
        review["disposition"] == "applied"
        and RANK[review["recommended_severity"]] > RANK[original]
    ):
        result["effective_severity"] = (
            review["recommended_severity"]
        )
        result["ai_adjusted"] = True

    return result
