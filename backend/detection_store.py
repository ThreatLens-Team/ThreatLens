"""Private persistent IAM processor storage. Not the user/assessment SQLite database.

Only HMAC account/source correlation keys are persisted, not raw identifiers.
The evidence IDs are the existing stable hashed Splunk _cd-derived IDs.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from detection_core import (
    _epoch, _source, ALLOWED_RESULTS, ALLOWED_TYPES,
    ai_payload_from_window, build_privacy_safe_window_normalized,
    detect_patterns_normalized,
)

from detection_geo import validate_geo_evidence

DB_FILE = Path(os.getenv(
    'THREATLENS_DETECTION_DB',
    str(Path(__file__).with_name('detection_state.sqlite3'))
))
KEY_FILE = Path(os.getenv(
    'THREATLENS_DETECTION_KEY',
    str(Path(__file__).with_name('.detection_hmac_key'))
))


def _secure_path(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and path.is_symlink():
        raise RuntimeError(f'Refusing symlink: {path}')


def load_key(path: Path = KEY_FILE) -> bytes:
    _secure_path(path)
    if not path.exists():
        # Atomic creation makes concurrent worker setup safe.
        try:
            descriptor = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(descriptor, 'wb') as stream:
                stream.write(secrets.token_bytes(32))
    if path.stat().st_mode & 0o077:
        raise RuntimeError('Correlation-key permissions must be 0600')
    key = path.read_bytes()
    if len(key) != 32:
        raise RuntimeError('Invalid HMAC key length; never silently replace a key')
    return key


@contextmanager
def db_connect(path: Path = DB_FILE):
    _secure_path(path)
    connection = sqlite3.connect(path, timeout=30)
    try:
        os.chmod(path, 0o600)
        connection.row_factory = sqlite3.Row
        connection.execute('PRAGMA foreign_keys = ON')
        connection.execute('PRAGMA busy_timeout = 30000')
        try:
            yield connection
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
    finally:
        connection.close()


def initialize(path: Path = DB_FILE) -> None:
    with db_connect(path) as conn:
        conn.executescript('''
        CREATE TABLE IF NOT EXISTS processor_checkpoints (
            client_id INTEGER PRIMARY KEY,
            index_epoch INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS iam_event_records (
            client_id INTEGER NOT NULL,
            event_id TEXT NOT NULL,
            index_epoch INTEGER NOT NULL,
            event_epoch REAL,
            event_type TEXT NOT NULL,
            result TEXT NOT NULL,
            account_token TEXT,
            source_token TEXT,
            privilege TEXT NOT NULL DEFAULT 'unknown',
            geo_country TEXT,
            geo_status TEXT NOT NULL DEFAULT 'UNKNOWN',
            PRIMARY KEY(client_id,event_id)
        );
        CREATE INDEX IF NOT EXISTS idx_iam_events_time
          ON iam_event_records(client_id,event_epoch);
        CREATE TABLE IF NOT EXISTS threat_detections (
            detection_id TEXT PRIMARY KEY,
            client_id INTEGER NOT NULL,
            detection_type TEXT NOT NULL,
            severity TEXT NOT NULL CHECK(severity IN ('LOW','MEDIUM','HIGH')),
            explanation TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX IF NOT EXISTS idx_threat_detections_client
          ON threat_detections(client_id, updated_at);
        CREATE TABLE IF NOT EXISTS threat_detection_evidence (
            detection_id TEXT NOT NULL,
            event_id TEXT NOT NULL,
            PRIMARY KEY(detection_id,event_id),
            FOREIGN KEY(detection_id) REFERENCES threat_detections(detection_id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_detection_evidence_event
          ON threat_detection_evidence(event_id);
        CREATE TABLE IF NOT EXISTS ai_review_queue (
            client_id INTEGER NOT NULL,
            event_id TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending'
              CHECK(status IN ('pending','completed','failed')),
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY(client_id,event_id)
        );
        ''')

        # Upgrade databases created before geographic enrichment.
        # Existing IAM events and checkpoints are preserved.
        columns = {
            row['name']
            for row in conn.execute(
                'PRAGMA table_info(iam_event_records)'
            )
        }

        if 'geo_country' not in columns:
            conn.execute(
                'ALTER TABLE iam_event_records '
                'ADD COLUMN geo_country TEXT'
            )

        if 'geo_status' not in columns:
            conn.execute(
                "ALTER TABLE iam_event_records "
                "ADD COLUMN geo_status TEXT NOT NULL DEFAULT 'UNKNOWN'"
            )


def checkpoint(client_id: int, path: Path = DB_FILE) -> int | None:
    with db_connect(path) as conn:
        row = conn.execute('SELECT index_epoch FROM processor_checkpoints WHERE client_id=?', (client_id,)).fetchone()
        return int(row['index_epoch']) if row else None


def _digest(key: bytes, client_id: int, label: str, text: str | None) -> str | None:
    if not text:
        return None
    data = f'{client_id}\0{label}\0{text}'.encode('utf-8')
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def transform_splunk_event(raw: dict[str, Any], client_id: int, key: bytes, *, trusted_source: bool = False) -> dict[str, Any]:
    """Validate Splunk record and minimize the durable representation."""
    cd = raw.get('_cd')
    if not isinstance(cd, str) or not cd.strip():
        raise ValueError('Splunk event is missing stable _cd identifier; refusing checkpoint')
    try:
        index_epoch = int(float(raw.get('tl_index_epoch') or raw.get('_indextime')))
    except (ValueError, TypeError):
        raise ValueError('Splunk event is missing usable _indextime; refusing checkpoint') from None
    if index_epoch <= 0:
        raise ValueError('Invalid index time')
    event_type = str(raw.get('event_type') or '').strip().upper()
    result = str(raw.get('result') or 'UNKNOWN').strip().upper()
    account = str(raw.get('email') or raw.get('user_id') or '').strip().casefold()
    if account in ('', 'unknown', 'none', 'null'):
        account = ''
    source = _source(raw.get('source_ip'))
    geo = validate_geo_evidence(
        raw.get('source_ip'),
        raw.get('Country'),
        trusted_source=trusted_source,
    )
    try:
        event_epoch = _epoch({'_time': raw.get('tl_event_epoch') or raw.get('_time')})
    except (TypeError, ValueError):
        event_epoch = None
    return {
        'client_id': client_id,
        'event_id': 'VC-' + hashlib.sha256(cd.encode()).hexdigest()[:24],
        'index_epoch': index_epoch,
        'event_epoch': event_epoch,
        'event_type': event_type if event_type in ALLOWED_TYPES else 'OTHER_IAM_EVENT',
        'result': result if result in ALLOWED_RESULTS else 'UNKNOWN',
        'account_token': _digest(key, client_id, 'account', account),
        'source_token': _digest(key, client_id, 'source', source),
        'privilege': (
            {
                'ADMIN': 'admin',
                'STAFF': 'staff',
                'CUSTOMER': 'customer',
            }.get(
                str(raw.get('user_type') or '').strip().upper(),
                'unknown',
            )
            if trusted_source else 'unknown'
        ),
        'geo_country': geo['country'],
        'geo_status': geo['geo_status'],
    }


def _normal(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    stored = dict(row)

    geo_status = stored.get('geo_status') or 'UNKNOWN'
    geo_country = (
        stored.get('geo_country')
        if geo_status == 'VERIFIED'
        else None
    )

    return {
        'ref': row['event_id'], 'type': row['event_type'], 'result': row['result'],
        'epoch': row['event_epoch'], 'account': row['account_token'],
        'source': row['source_token'], 'privilege': row['privilege'],
        'geo_country': geo_country,
        'geo_status': geo_status,
    }


def _rank(severity: str) -> int:
    return {'LOW': 1, 'MEDIUM': 2, 'HIGH': 3}[severity]


def _upsert_detection(conn: sqlite3.Connection, client_id: int, detection: dict[str, Any]) -> bool:
    refs = list(dict.fromkeys(detection['event_ids']))
    if not refs:
        return False
    # One attack episode is kept as one detection as new evidence arrives.
    matching = conn.execute('''
        SELECT DISTINCT d.detection_id FROM threat_detections d
        JOIN threat_detection_evidence e ON e.detection_id=d.detection_id
        WHERE d.client_id=? AND d.detection_type=? AND e.event_id IN (%s)
        ORDER BY d.detection_id
    ''' % ','.join('?' * len(refs)), (client_id, detection['detection_type'], *refs)).fetchall()
    if matching:
        selected = matching[0]['detection_id']
        current = conn.execute('SELECT severity FROM threat_detections WHERE detection_id=?', (selected,)).fetchone()
        severity = detection['severity'] if _rank(detection['severity']) > _rank(current['severity']) else current['severity']
        # A rare bridge between episodes merges evidence and removes duplicate alerts.
        for old in matching[1:]:
            old_id = old['detection_id']
            conn.execute('''INSERT OR IGNORE INTO threat_detection_evidence(detection_id,event_id)
                SELECT ?,event_id FROM threat_detection_evidence WHERE detection_id=?''', (selected, old_id))
            old_severity = conn.execute('SELECT severity FROM threat_detections WHERE detection_id=?', (old_id,)).fetchone()['severity']
            if _rank(old_severity) > _rank(severity):
                severity = old_severity
            conn.execute('DELETE FROM threat_detections WHERE detection_id=?', (old_id,))
        conn.execute('''UPDATE threat_detections SET severity=?, explanation=?,
            updated_at=CURRENT_TIMESTAMP WHERE detection_id=?''', (severity, detection['explanation'], selected))
    else:
        selected = detection['id']
        conn.execute('''INSERT INTO threat_detections
          (detection_id,client_id,detection_type,severity,explanation)
          VALUES (?,?,?,?,?)''', (selected, client_id, detection['detection_type'], detection['severity'], detection['explanation']))
    conn.executemany('''INSERT OR IGNORE INTO threat_detection_evidence(detection_id,event_id)
        VALUES (?,?)''', ((selected, ref) for ref in refs))
    return not bool(matching)


def save_chunk_and_advance(client_id: int, rows: list[dict[str, Any]], new_checkpoint: int,
                           path: Path = DB_FILE) -> dict[str, int]:
    """Atomic checkpoint: a search failure or DB error never advances progress."""
    if new_checkpoint < 1:
        raise ValueError('Checkpoint must be positive')
    with db_connect(path) as conn:
        conn.execute('BEGIN IMMEDIATE')
        old = conn.execute('SELECT index_epoch FROM processor_checkpoints WHERE client_id=?', (client_id,)).fetchone()
        if old and new_checkpoint < int(old['index_epoch']):
            raise ValueError('Cannot regress processing checkpoint')
        new_refs = []
        new_epochs = []
        for event in rows:
            if event['client_id'] != client_id:
                raise ValueError('Cross-client event rejected')
            # Older event records may not contain geographic fields.
            persisted_event = dict(event)
            persisted_event.setdefault('geo_country', None)
            persisted_event.setdefault('geo_status', 'UNKNOWN')

            # Geographic location must remain unknown unless verified.
            if persisted_event['geo_status'] != 'VERIFIED':
                persisted_event['geo_country'] = None
            elif not persisted_event['geo_country']:
                raise ValueError('Verified geographic evidence requires a country')

            result = conn.execute('''INSERT OR IGNORE INTO iam_event_records
              (client_id,event_id,index_epoch,event_epoch,event_type,result,
               account_token,source_token,privilege,geo_country,geo_status)
              VALUES (:client_id,:event_id,:index_epoch,:event_epoch,:event_type,:result,
                      :account_token,:source_token,:privilege,:geo_country,:geo_status)''',
                      persisted_event)
            if result.rowcount:
                new_refs.append(event['event_id'])
                if event['event_epoch'] is not None:
                    new_epochs.append(event['event_epoch'])
                conn.execute('''INSERT OR IGNORE INTO ai_review_queue(client_id,event_id)
                    VALUES (?,?)''', (client_id, event['event_id']))
        candidates = []
        if new_epochs:
            # Phase 1 rules correlate within 5 minutes; include both sides of each new event.
            # Use Python extrema to avoid SQLite variable limits on large batches.
            related = conn.execute('''SELECT * FROM iam_event_records WHERE client_id=?
                AND event_epoch BETWEEN ? AND ? ORDER BY event_epoch,event_id''',
                (client_id, min(new_epochs)-300, max(new_epochs)+300)).fetchall()
            candidates = detect_patterns_normalized([_normal(r) for r in related])
        created = sum(_upsert_detection(conn, client_id, d) for d in candidates)
        conn.execute('''INSERT INTO processor_checkpoints(client_id,index_epoch) VALUES (?,?)
            ON CONFLICT(client_id) DO UPDATE SET index_epoch=excluded.index_epoch''', (client_id, new_checkpoint))
        return {'new_events': len(new_refs), 'new_detections': created, 'ai_queued': len(new_refs)}


def list_detections(client_id: int, path: Path = DB_FILE, limit: int = 100) -> list[dict[str, Any]]:
    with db_connect(path) as conn:
        records = conn.execute('''SELECT d.detection_id,d.detection_type,d.severity,d.explanation,
          d.updated_at,COUNT(e.event_id) AS event_count FROM threat_detections d
          LEFT JOIN threat_detection_evidence e ON e.detection_id=d.detection_id
          WHERE d.client_id=? GROUP BY d.detection_id ORDER BY d.updated_at DESC,d.detection_id DESC LIMIT ?''',
          (client_id, min(max(limit, 1), 500))).fetchall()
        return [dict(row) for row in records]


def counts(client_id: int, path: Path = DB_FILE) -> dict[str, int]:
    with db_connect(path) as conn:
        return {
            'events': conn.execute('SELECT COUNT(*) FROM iam_event_records WHERE client_id=?', (client_id,)).fetchone()[0],
            'detections': conn.execute('SELECT COUNT(*) FROM threat_detections WHERE client_id=?', (client_id,)).fetchone()[0],
            'ai_review_pending': conn.execute('''SELECT COUNT(*) FROM ai_review_queue
              WHERE client_id=? AND status='pending' ''', (client_id,)).fetchone()[0],
        }


def ai_window_for_event(client_id: int, event_id: str, path: Path = DB_FILE,
                        hours: int = 24) -> dict[str, Any]:
    """For future AI worker: returns sanitized payload, never raw DB values."""
    with db_connect(path) as conn:
        anchor = conn.execute('SELECT event_epoch FROM iam_event_records WHERE client_id=? AND event_id=?',
                              (client_id, event_id)).fetchone()
        if not anchor:
            raise ValueError('Event does not exist')
        if anchor['event_epoch'] is None:
            rows = conn.execute('SELECT * FROM iam_event_records WHERE client_id=? AND event_id=?',
                                (client_id, event_id)).fetchall()
        else:
            rows = conn.execute('''SELECT * FROM iam_event_records WHERE client_id=? AND
                event_epoch BETWEEN ? AND ? ORDER BY event_epoch,event_id''',
                (client_id, anchor['event_epoch'] - hours*3600, anchor['event_epoch'])).fetchall()
    # Correlation filtering and pseudonymous A1/S1 labels happen inside Phase 1 core.
    return ai_payload_from_window(build_privacy_safe_window_normalized([_normal(r) for r in rows], event_id, hours))
