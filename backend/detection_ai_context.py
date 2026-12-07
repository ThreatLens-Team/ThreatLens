"""Privacy-safe correlated evidence for rule-based AI investigations."""

from collections import Counter
from math import isfinite

from fastapi import HTTPException

from detection_store import DB_FILE, db_connect
from privacy_scenarios import ALLOWED_EVENT_TYPES, ALLOWED_OUTCOMES


# These descriptions reflect the existing detection_core.py rules.
# They are not instructions for the AI to independently trigger alerts.
RULE_CRITERIA = {
    "REPEATED_LOGIN_FAILURES":
        "At least 5 failed logins for one account within 5 minutes.",

    "SUCCESS_AFTER_FAILURES":
        "At least 3 failed logins followed by a successful login "
        "for the same account and observed source within 5 minutes.",

    "POSSIBLE_PASSWORD_SPRAYING":
        "Failed logins affecting at least 5 distinct accounts "
        "from one observed source within 5 minutes.",

    "RAPID_CROSS_COUNTRY_LOGINS":
        "Successful logins for one account from different verified "
        "countries within 5 minutes. Travel feasibility is not proven.",

    "AUTHORIZATION_DENIALS_AFTER_LOGIN":
        "At least 2 authorization denials following a successful login "
        "from the same observed source within 5 minutes.",

    "REPEATED_UNAUTHORIZED_ACCESS":
        "At least 3 authorization denials for one account "
        "within 5 minutes.",

    "POSSIBLE_ACCOUNT_CREATION_BURST":
        "At least 3 successful account-creation events from "
        "one observed source within 10 minutes.",
}

MAX_EVIDENCE = 2000
MAX_SEQUENCE = 40



def summarize_privilege_evidence(rows):
    """Summarize logged roles without exposing account identifiers."""

    counts = {
        "admin": 0,
        "staff": 0,
        "customer": 0,
        "unknown": 0,
    }

    administrator_tokens = set()

    for row in rows:
        role = str(
            row["privilege"] or "unknown"
        ).strip().lower()

        if role not in counts:
            role = "unknown"

        counts[role] += 1

        if role == "admin" and row["account_token"]:
            administrator_tokens.add(row["account_token"])

    if counts["admin"] > 0:
        involvement = "observed"
    elif counts["unknown"] > 0:
        involvement = "unknown"
    else:
        involvement = "not_observed"

    return {
        "administrator_involvement": involvement,
        "administrator_event_count": counts["admin"],
        "distinct_observed_administrator_accounts":
            len(administrator_tokens),
        "staff_event_count": counts["staff"],
        "customer_event_count": counts["customer"],
        "unknown_privilege_event_count": counts["unknown"],
        "privilege_source": "trusted_server_logged_role",
    }


def build_detection_ai_context(client_id: int, detection_id: str):
    """Summarize persisted evidence without exposing identities."""

    with db_connect(DB_FILE) as db:
        detection = db.execute(
            """
            SELECT detection_type, severity
            FROM threat_detections
            WHERE client_id = ? AND detection_id = ?
            """,
            (client_id, detection_id),
        ).fetchone()

        if detection is None:
            raise HTTPException(404, "Detection not found")

        kind = detection["detection_type"]

        if kind not in RULE_CRITERIA:
            raise HTTPException(
                409,
                "Detection is not eligible for rule-based AI analysis",
            )

        rows = db.execute(
            """
            SELECT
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
             AND r.client_id = ?
            WHERE e.detection_id = ?
            ORDER BY r.event_epoch, r.event_id
            LIMIT ?
            """,
            (client_id, detection_id, MAX_EVIDENCE + 1),
        ).fetchall()

    if not rows:
        raise HTTPException(
            409, "Detection has no available supporting events"
        )

    if len(rows) > MAX_EVIDENCE:
        raise HTTPException(
            409, "Detection exceeds safe AI evidence limit"
        )

    permitted_types = ALLOWED_EVENT_TYPES | {"ACCESS_DENIED"}

    def safe_type(value):
        return value if value in permitted_types else "OTHER"

    def safe_result(value):
        return value if value in ALLOWED_OUTCOMES else "UNKNOWN"

    type_counts = Counter(safe_type(r["event_type"]) for r in rows)
    result_counts = Counter(safe_result(r["result"]) for r in rows)

    accounts = {
        r["account_token"]
        for r in rows
        if r["account_token"]
    }
    sources = {
        r["source_token"]
        for r in rows
        if r["source_token"]
    }

    verified_countries = {
        r["geo_country"].strip().casefold()
        for r in rows
        if r["event_type"] == "LOGIN_SUCCESS"
        and r["result"] == "SUCCESS"
        and r["geo_status"] == "VERIFIED"
        and isinstance(r["geo_country"], str)
        and r["geo_country"].strip()
    }

    timestamps = [
        float(r["event_epoch"])
        for r in rows
        if isinstance(r["event_epoch"], (int, float))
        and isfinite(r["event_epoch"])
    ]

    first = min(timestamps) if timestamps else None

    sequence = []
    for row in rows[:MAX_SEQUENCE]:
        epoch = row["event_epoch"]
        relative_seconds = None

        if (
            first is not None
            and isinstance(epoch, (int, float))
            and isfinite(epoch)
        ):
            relative_seconds = max(0, int(epoch - first))

        sequence.append({
            "event_type": safe_type(row["event_type"]),
            "result": safe_result(row["result"]),
            "relative_seconds": relative_seconds,
        })

    return {
        "schema_version": 2,
        "record_kind": "rule_based_detection",
        "detection_type": kind,
        "detection_severity": detection["severity"],
        "account_privilege": summarize_privilege_evidence(rows),
        "rule_criteria": RULE_CRITERIA[kind],
        "supporting_event_count": len(rows),
        "event_type_counts": dict(sorted(type_counts.items())),
        "event_result_counts": dict(sorted(result_counts.items())),
        "distinct_observed_accounts": len(accounts),
        "distinct_observed_sources": len(sources),
        "events_missing_account_context": sum(
            not r["account_token"] for r in rows
        ),
        "events_missing_source_context": sum(
            not r["source_token"] for r in rows
        ),
        "distinct_verified_countries": len(verified_countries),
        "observation_span_seconds": (
            round(max(timestamps) - first)
            if first is not None else None
        ),
        "relative_event_sequence": sequence,
        "sequence_truncated": len(rows) > MAX_SEQUENCE,
        "assessment_limitations": [
            "A detection indicates suspicious behavior, not confirmed compromise.",
            "Severity is assigned by the ThreatLens detection engine.",
            "Account and source counts include only available correlation tokens.",
            "The supplied sequence contains relative timing, not raw timestamps.",
            "No username, IP address, raw log, or correlation token is supplied.",
        ],
    }
