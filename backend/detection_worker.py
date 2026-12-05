"""Phase 2: opt-in persistent Splunk IAM poller. Run as a separate process.

python detection_worker.py --once
python detection_worker.py --loop --interval 60

Only the fixed Vet Clinic source is enabled. No emails or OpenAI calls.
"""
from __future__ import annotations

import argparse
import fcntl
import logging
import os
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import quote, urlsplit

import httpx
from dotenv import load_dotenv

from auth.database import get_connection
from detection_store import (
    DB_FILE, KEY_FILE, checkpoint, counts, initialize, load_key,
    save_chunk_and_advance, transform_splunk_event,
)

load_dotenv(Path(__file__).with_name('.env'))
LOGGER = logging.getLogger('threatlens.detection_worker')
LOCK_FILE = Path(__file__).with_name('.detection_processor.lock')

# Same fixed source / host / sourcetype as the authorized Vet Clinic dashboard.
VET_CLINIC_SEARCH = (
    'search index=threatlens '
    'source="/root/vet-clinic/backend/api/logs/iam-security.log" '
    'host="ubuntu-COSC4380-04" '
    'sourcetype="threatlens:iam:json" '
    'earliest=0 _index_earliest={start} _index_latest={end} '
    '| eval tl_event_epoch=tonumber(_time), tl_index_epoch=tonumber(_indextime) '
    '| eval Country=null() '
    '| iplocation source_ip '
    '| fields _cd tl_event_epoch tl_index_epoch event_type email user_id result source_ip Country user_type reason http_status '
    '| sort 0 tl_index_epoch _cd'
)


def vet_clinic_id() -> int:
    with get_connection() as conn:
        row = conn.execute("SELECT id,is_active FROM clients WHERE name='Vet Clinic'").fetchone()
    if row is None:
        raise RuntimeError('Vet Clinic client is not configured')
    if not row['is_active']:
        raise RuntimeError('Vet Clinic client is inactive; refusing to collect')
    return int(row['id'])


def _tls_verify(url: str):
    """Local loopback Splunk self-signed cert is permitted; remote TLS must verify."""
    host = (urlsplit(url).hostname or '').lower()
    if urlsplit(url).scheme != 'https':
        if host not in ('127.0.0.1', 'localhost', '::1'):
            raise RuntimeError('Remote Splunk must use HTTPS')
        return False
    custom_ca = os.getenv('SPLUNK_CA_BUNDLE')
    if custom_ca:
        return custom_ca
    return host not in ('127.0.0.1', 'localhost', '::1')


class SplunkReader:
    def __init__(self):
        url = (os.getenv('SPLUNK_URL') or '').rstrip('/')
        username = os.getenv('SPLUNK_USERNAME')
        password = os.getenv('SPLUNK_PASSWORD')
        if not (url and username and password):
            raise RuntimeError('Splunk credentials are missing from backend/.env')
        self.base = url
        self.client = httpx.Client(
            auth=(username, password), verify=_tls_verify(url), timeout=100,
            follow_redirects=False,
        )

    def close(self):
        self.client.close()

    def _request(self, method: str, path: str, **kwargs):
        response = self.client.request(method, f'{self.base}{path}', **kwargs)
        if response.status_code >= 400:
            # Avoid emitting a response body or credentials into logs.
            raise RuntimeError(f'Splunk {method} request failed (HTTP {response.status_code})')
        return response

    def fetch(self, start: int, end: int, page_size: int = 250) -> list[dict]:
        """Create a bounded index-time job and retrieve *all* result pages.

        A failure raises and prevents cursor movement. No head 100 limit.
        """
        if not 0 < start < end:
            raise ValueError('Invalid index-time window')
        if not 1 <= page_size <= 1000:
            raise ValueError('Invalid page size')
        search = VET_CLINIC_SEARCH.format(start=start, end=end)
        result = self._request('POST', '/services/search/jobs', data={
            'search': search, 'output_mode': 'json', 'exec_mode': 'normal',
        }).json()
        sid = result.get('sid')
        if not isinstance(sid, str) or not sid:
            raise RuntimeError('Splunk did not return a job ID')
        location = '/services/search/jobs/' + quote(sid, safe='')
        results_location = '/services/search/v2/jobs/' + quote(sid, safe='') + '/results'
        try:
            deadline = time.monotonic() + 180
            while True:
                status = self._request('GET', location, params={'output_mode': 'json'}).json()
                entry = status.get('entry') or []
                if not entry:
                    raise RuntimeError('Splunk search job status was unavailable')
                details = entry[0].get('content') or {}
                if str(details.get('isFailed', '0')).lower() in ('1','true') or \
                   str(details.get('dispatchState', '')).upper() == 'FAILED':
                    raise RuntimeError('Splunk search job failed')
                if str(details.get('isDone', '0')).lower() in ('1','true'):
                    break
                if time.monotonic() >= deadline:
                    raise TimeoutError('Splunk search job timed out')
                time.sleep(1)
            if str(details.get('isTruncated', '0')).lower() in ('1','true'):
                raise RuntimeError('Splunk search reported truncated results; cursor not advanced')
            all_rows = []
            offset = 0
            while True:
                payload = self._request('GET', results_location, params={
                    'output_mode': 'json', 'count': page_size, 'offset': offset,
                }).json()
                rows = payload.get('results')
                if not isinstance(rows, list):
                    raise RuntimeError('Unexpected Splunk results response; cursor not advanced')
                all_rows.extend(rows)
                if len(rows) < page_size:
                    break
                offset += len(rows)
            count = details.get('resultCount')
            if count is not None and int(count) != len(all_rows):
                raise RuntimeError('Splunk job result-count mismatch; cursor not advanced')
            return all_rows
        finally:
            try:
                self._request('DELETE', location)
            except Exception:
                LOGGER.warning('Could not delete a completed Splunk search job')


@contextmanager
def _exclusive_lock():
    fd = os.open(str(LOCK_FILE), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError('Another ThreatLens detection processor is already running') from None
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def process_once(fetch, *, client_id: int, key: bytes,
                 database=DB_FILE, now: int | None = None,
                 backfill_hours: int = 24, overlap_seconds: int = 120,
                 slice_seconds: int = 21600, safety_lag_seconds: int = 10) -> dict:
    """Pure orchestration; fetch is injectable for offline unit tests.

    Checkpoint advances only after an entire complete time slice succeeds.
    """
    initialize(database)
    if not 1 <= backfill_hours <= 24*90:
        raise ValueError('backfill_hours must be 1-2160')
    now = int(time.time()) if now is None else now
    finish = now - safety_lag_seconds
    previous = checkpoint(client_id, database)
    start = max(1, (previous - overlap_seconds) if previous is not None
                else (finish - backfill_hours * 3600))
    totals = {'new_events': 0, 'new_detections': 0, 'ai_queued': 0, 'slices': 0}
    while start < finish:
        end = min(start + slice_seconds, finish)
        raw_rows = fetch(start, end)
        transformed = [transform_splunk_event(row, client_id, key, trusted_source=True) for row in raw_rows]
        # Detect improperly scoped or corrupted search results before checkpointing.
        if any(not start <= row['index_epoch'] < end for row in transformed):
            raise RuntimeError('Splunk returned an out-of-window event; cursor not advanced')
        result = save_chunk_and_advance(client_id, transformed, end, database)
        for field in ('new_events', 'new_detections', 'ai_queued'):
            totals[field] += result[field]
        totals['slices'] += 1
        start = end
    totals.update(counts(client_id, database))
    totals['checkpoint'] = checkpoint(client_id, database)
    return totals


def main():
    parser = argparse.ArgumentParser(description='Opt-in Vet Clinic Splunk detection processor')
    run = parser.add_mutually_exclusive_group(required=True)
    run.add_argument('--once', action='store_true', help='Process available index-time windows once')
    run.add_argument('--loop', action='store_true', help='Keep polling for newly indexed events')
    parser.add_argument('--interval', type=int, default=60, help='Loop polling interval, seconds')
    parser.add_argument('--backfill-hours', type=int, default=24,
                        help='Only on first run (default 24 hours; supports up to 90 days)')
    args = parser.parse_args()
    if args.interval < 15:
        parser.error('Minimum polling interval is 15 seconds')
    logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')
    key = load_key()
    client_id = vet_clinic_id()
    reader = SplunkReader()
    try:
        with _exclusive_lock():
            while True:
                try:
                    stats = process_once(reader.fetch, client_id=client_id,
                                         key=key, backfill_hours=args.backfill_hours)
                    print(f'Phase 2: {stats}', flush=True)
                except Exception as exc:
                    LOGGER.error('Detection processing failed: %s', type(exc).__name__)
                    if args.once:
                        raise SystemExit(1) from None
                if not args.loop:
                    break
                time.sleep(args.interval)
    finally:
        reader.close()


if __name__ == '__main__':
    main()
