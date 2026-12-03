"""Standalone opt-in privacy-safe AI anomaly screener for Phase 2's queue.

Initial no-network verification:
  .venv/bin/python detection_ai_worker.py --dry-run

To permit actual OpenAI traffic, explicitly set AI_DISCOVERY_ENABLED=true in
backend/.env and use --live. Never run two screeners in the same worktree.
The analyst-facing AI investigation report remains a separate workflow.
"""
from __future__ import annotations

import argparse
import fcntl
import logging
import os
import time
from contextlib import contextmanager
from pathlib import Path

from dotenv import load_dotenv

from detection_ai import OpenAIAnomalyReviewer, validate_model_reply
from detection_ai_store import (
    initialize_ai, pending_jobs, review_context, complete_review, review_stats,
)
from detection_store import DB_FILE

load_dotenv(Path(__file__).with_name('.env'))
LOG = logging.getLogger('threatlens.ai_screening')
LOCK_PATH = Path(__file__).with_name('.detection_ai.lock')


@contextmanager
def exclusive_lock():
    fd = os.open(str(LOCK_PATH), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError('Another ThreatLens AI screener is running') from None
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def screen_batch(reviewer, database: Path = DB_FILE, limit: int = 10) -> dict:
    """Offline injectable reviewer. A failed review never consumes its queue item.

    Network calls occur outside DB transactions; completion is atomic. The
    process-wide lock lives at the CLI level, not inside this function.
    """
    initialize_ai(database)
    summary = {'reviewed': 0, 'none': 0, 'suspicious': 0, 'new_detections': 0}
    for client_id, event_id in pending_jobs(database, limit):
        outbound, alias_map = review_context(client_id, event_id, database)
        reply = validate_model_reply(reviewer.review(outbound), outbound)
        result = complete_review(
            client_id, event_id, outbound, alias_map, reply,
            getattr(reviewer, 'model', 'local-test-reviewer'), database,
        )
        if result['new_review']:
            summary['reviewed'] += 1
            if result['severity'] == 'NONE':
                summary['none'] += 1
            else:
                summary['suspicious'] += 1
            if result['new_detection']:
                summary['new_detections'] += 1
    summary.update(review_stats(database))
    return summary


def main():
    parser = argparse.ArgumentParser(description='Privacy-safe IAM anomaly screening (Phase 3)')
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--dry-run', action='store_true', help='Inspect pending count and validate a sample without OpenAI')
    mode.add_argument('--live', action='store_true', help='Call OpenAI after explicit configuration opt-in')
    parser.add_argument('--limit', type=int, default=10, help='Maximum queue items processed per cycle (1-100)')
    parser.add_argument('--loop', action='store_true', help='Repeat live processing every interval')
    parser.add_argument('--interval', type=int, default=60, help='Seconds between live loops; min 15')
    args = parser.parse_args()
    if args.limit < 1 or args.limit > 100:
        parser.error('Limit must be between 1 and 100')
    if args.interval < 15:
        parser.error('Interval must be at least 15 seconds')
    if args.loop and not args.live:
        parser.error('--loop requires --live')
    logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')
    initialize_ai()
    with exclusive_lock():
        if args.dry_run:
            jobs = pending_jobs(limit=args.limit)
            for client_id, event_id in jobs:
                # Validate outbound schema without printing raw or pseudonymous data.
                review_context(client_id, event_id)
            print({'mode': 'DRY_RUN', 'sample_contexts_checked': len(jobs),
                   **review_stats()}, flush=True)
            return

        if os.getenv('AI_DISCOVERY_ENABLED', '').strip().lower() != 'true':
            raise SystemExit('AI_DISCOVERY_ENABLED=true required in backend/.env for --live')
        reviewer = OpenAIAnomalyReviewer()
        while True:
            try:
                stats = screen_batch(reviewer, limit=args.limit)
                print(f'Phase 3: {stats}', flush=True)
            except Exception as exc:
                # Never log request bodies, API response text or customer data.
                LOG.error('AI screening stopped on %s; queue remains pending for retry', type(exc).__name__)
                if not args.loop:
                    raise SystemExit(1) from None
            if not args.loop:
                break
            time.sleep(args.interval)


if __name__ == '__main__':
    main()
