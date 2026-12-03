"""Phase 3 AI screening persistence. State is separate from ThreatLens users DB.

Persist only assessed/validated results and existing hashed event references.
Raw user identifiers and free-form model text are never stored here.
"""
from __future__ import annotations

from hashlib import sha256
from pathlib import Path
from typing import Any

from detection_ai import adjudicate, validate_model_reply, validate_outbound
from detection_core import ai_payload_from_window, build_privacy_safe_window_normalized
from detection_store import (
    DB_FILE, _normal, _rank, _upsert_detection, db_connect, initialize,
)


def initialize_ai(path: Path = DB_FILE) -> None:
    initialize(path)
    with db_connect(path) as conn:
        conn.execute('''CREATE TABLE IF NOT EXISTS ai_review_results (
            client_id INTEGER NOT NULL,
            event_id TEXT NOT NULL,
            assessment TEXT NOT NULL CHECK(assessment IN ('NONE','LOW','MEDIUM','HIGH')),
            reason_code TEXT NOT NULL,
            confidence TEXT NOT NULL CHECK(confidence IN ('low','medium','high')),
            detection_id TEXT,
            model_name TEXT NOT NULL,
            reviewed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY(client_id,event_id)
        )''')


def pending_jobs(path: Path = DB_FILE, limit: int = 10) -> list[tuple[int, str]]:
    if not 1 <= limit <= 100:
        raise ValueError('Limit must be between 1 and 100')
    with db_connect(path) as conn:
        rows = conn.execute('''SELECT q.client_id,q.event_id
            FROM ai_review_queue AS q
            JOIN iam_event_records AS e ON
              e.client_id=q.client_id AND e.event_id=q.event_id
            WHERE q.status='pending'
            ORDER BY q.rowid LIMIT ?''', (limit,)).fetchall()
        return [(int(r['client_id']), r['event_id']) for r in rows]


def review_context(client_id: int, event_id: str, path: Path = DB_FILE) -> tuple[dict, dict]:
    """Returns sanitized outbound payload and local alias->event-ID map.

    The map must never be included in the model request.  The event timestamp
    is only used to select relative event order, never forwarded exactly.
    """
    with db_connect(path) as conn:
        item = conn.execute('''SELECT event_epoch FROM iam_event_records
            WHERE client_id=? AND event_id=?''', (client_id, event_id)).fetchone()
        if item is None:
            raise ValueError('Anchor missing in selected client')
        if item['event_epoch'] is None:
            rows = conn.execute('''SELECT * FROM iam_event_records
                WHERE client_id=? AND event_id=?''', (client_id, event_id)).fetchall()
        else:
            rows = conn.execute('''SELECT * FROM iam_event_records
                WHERE client_id=? AND event_epoch BETWEEN ? AND ?
                ORDER BY event_epoch,event_id''',
                (client_id, item['event_epoch'] - 86400, item['event_epoch'])).fetchall()
    context = build_privacy_safe_window_normalized([_normal(r) for r in rows], event_id, 24)
    alias_map = context['_event_ref_map']
    anchor_alias = next((alias for alias, ref in alias_map.items() if ref == event_id), None)
    if anchor_alias is None:
        raise ValueError('Anchor missing from constructed context')
    outbound = ai_payload_from_window(context)
    outbound['anchor_ref'] = anchor_alias
    return validate_outbound(outbound), alias_map


def complete_review(client_id: int, event_id: str, outbound: dict[str, Any],
                    alias_map: dict[str, str], model_reply: dict[str, Any],
                    model_name: str, path: Path = DB_FILE) -> dict[str, Any]:
    """Atomically complete one review and create an evidence-backed alert, if any.

    A process crash before commit leaves the pending queue item for a retry.
    A duplicate review cannot create a second alert or increment completion.
    """
    payload = validate_outbound(outbound)
    checked = validate_model_reply(model_reply, payload)
    resolved = adjudicate(checked, payload)
    refs = resolved['evidence_refs']
    if set(alias_map) != {e['ref'] for e in payload['events']} or alias_map[payload['anchor_ref']] != event_id:
        raise ValueError('Mismatched local evidence mapping')
    selected = [alias_map[alias] for alias in refs]
    if len(selected) != len(set(selected)):
        raise ValueError('Duplicate internal evidence')
    if not model_name or len(model_name) > 80:
        raise ValueError('Invalid model name')

    severity = resolved['severity']
    detection_id = None
    with db_connect(path) as conn:
        conn.execute('BEGIN IMMEDIATE')
        status = conn.execute('''SELECT status FROM ai_review_queue WHERE client_id=? AND event_id=?''',
                              (client_id, event_id)).fetchone()
        if status is None:
            raise ValueError('Review was not queued')
        if status['status'] != 'pending':
            return {'new_review': False, 'new_detection': False, 'severity': None}
        # Confirm cited event IDs belong to the same client within this tx.
        if selected:
            found = conn.execute('''SELECT event_id FROM iam_event_records WHERE client_id=?
                AND event_id IN (%s)''' % ','.join('?' * len(selected)),
                (client_id, *selected)).fetchall()
            if {r['event_id'] for r in found} != set(selected):
                raise ValueError('Evidence did not match client event records')

        new_detection = False
        if severity != 'NONE':
            # A proposal wholly explained by an existing known-pattern rule
            # should enrich that alert, not duplicate it.
            matching_rule = None
            rules = conn.execute("""SELECT detection_id,severity FROM threat_detections
                WHERE client_id=? AND detection_type!='AI_SUSPICIOUS_ACTIVITY'""",
                (client_id,)).fetchall()
            for rule in rules:
                rule_refs = {r['event_id'] for r in conn.execute("""
                    SELECT event_id FROM threat_detection_evidence WHERE detection_id=?""",
                    (rule['detection_id'],)).fetchall()}
                if set(selected).issubset(rule_refs):
                    matching_rule = rule
                    break
            if matching_rule is not None:
                detection_id = matching_rule['detection_id']
                if _rank(severity) > _rank(matching_rule['severity']):
                    conn.execute("""UPDATE threat_detections SET severity=?,
                        updated_at=CURRENT_TIMESTAMP WHERE detection_id=?""",
                        (severity, detection_id))
            else:
                # Exact episode IDs are deterministic. Phase 2's upsert also
                # merges overlapping AI findings into one episode.
                stable_key = f'{client_id}|AI_SUSPICIOUS_ACTIVITY|' + '|'.join(sorted(selected))
                detection_id = 'AI-' + sha256(stable_key.encode()).hexdigest()[:24]
                labels = {
                    'AUTHENTICATION_ANOMALY': 'unusual authentication activity',
                    'ACCOUNT_CHANGE_ANOMALY': 'unusual account-change sequence',
                    'AUTHORIZATION_ANOMALY': 'unusual authorization activity',
                    'MFA_ANOMALY': 'unusual MFA activity',
                    'SESSION_ANOMALY': 'unusual session activity',
                    'UNUSUAL_EVENT_SEQUENCE': 'an unusual IAM event sequence',
                }
                # No model free text is published.
                explanation = (f'AI flagged {labels.get(resolved["reason_code"], "unusual IAM activity")} '
                               f'across {len(selected)} observed event(s); potential concern, analyst review required.')
                new_detection = _upsert_detection(conn, client_id, {
                    'id': detection_id,
                    'event_ids': selected,
                    'detection_type': 'AI_SUSPICIOUS_ACTIVITY',
                    'severity': severity,
                    'explanation': explanation,
                })
                existing = conn.execute("""SELECT d.detection_id FROM threat_detections d
                     JOIN threat_detection_evidence e ON e.detection_id=d.detection_id
                     WHERE d.client_id=? AND d.detection_type='AI_SUSPICIOUS_ACTIVITY'
                       AND e.event_id=? LIMIT 1""", (client_id, selected[0])).fetchone()
                if existing:
                    detection_id = existing['detection_id']
        conn.execute('''INSERT INTO ai_review_results
          (client_id,event_id,assessment,reason_code,confidence,detection_id,model_name)
          VALUES (?,?,?,?,?,?,?)''',
            (client_id, event_id, severity, resolved['reason_code'],
             resolved['confidence'], detection_id, model_name))
        updated = conn.execute('''UPDATE ai_review_queue SET status='completed'
            WHERE client_id=? AND event_id=? AND status='pending' ''', (client_id, event_id))
        if updated.rowcount != 1:
            raise RuntimeError('Review queue update failed')
    return {'new_review': True, 'new_detection': new_detection,
            'severity': severity, 'detection_id': detection_id}


def review_stats(path: Path = DB_FILE) -> dict[str, int]:
    with db_connect(path) as conn:
        return dict(conn.execute('''SELECT
            (SELECT COUNT(*) FROM ai_review_queue WHERE status='pending') AS pending,
            (SELECT COUNT(*) FROM ai_review_queue WHERE status='completed') AS completed,
            (SELECT COUNT(*) FROM ai_review_results WHERE assessment!='NONE') AS suspicious_reviews''').fetchone())
