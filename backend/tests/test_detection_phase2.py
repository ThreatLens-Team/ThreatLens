"""Offline Phase 2 tests: no Splunk, OpenAI, SMTP, or production database."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from detection_store import (
    ai_window_for_event, checkpoint, counts, db_connect, initialize, load_key,
    save_chunk_and_advance, transform_splunk_event,
)
from detection_worker import process_once, VET_CLINIC_SEARCH

CLIENT = 12
START = 1800000000
KEY = b'0123456789abcdefghijklmnopqrstuvwxyz'


def event(i, typ='LOGIN_FAILURE', *, account='a@example.test', ip='203.0.113.7',
          time=None, index_time=None):
    return {
        '_cd': f'155:{i}',
        'tl_index_epoch': START + 1 + i if index_time is None else index_time,
        'tl_event_epoch': START + i * 30 if time is None else time,
        'event_type': typ,
        'result': 'FAILURE' if typ == 'LOGIN_FAILURE' else 'SUCCESS',
        'email': account,
        'source_ip': ip,
    }


class PersistenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / 'state.sqlite3'
        initialize(self.db)

    def tearDown(self):
        self.tmp.cleanup()

    def cycle(self, raw, next_checkpoint=START+100):
        rows = [transform_splunk_event(r, CLIENT, KEY) for r in raw]
        return save_chunk_and_advance(CLIENT, rows, next_checkpoint, self.db)

    def test_event_dedupe_and_checkpoint(self):
        sample = [event(1)]
        first = self.cycle(sample)
        second = self.cycle(sample, START+101)
        self.assertEqual(first['new_events'], 1)
        self.assertEqual(second['new_events'], 0)
        self.assertEqual(counts(CLIENT, self.db)['events'], 1)
        self.assertEqual(counts(CLIENT, self.db)['ai_review_pending'], 1)
        self.assertEqual(checkpoint(CLIENT, self.db), START+101)

    def test_repeated_failures_one_detection_and_stable_evidence(self):
        self.cycle([event(i) for i in range(5)])
        self.assertEqual(counts(CLIENT, self.db)['detections'], 1)
        self.cycle([event(i) for i in range(6)], START+150)
        self.assertEqual(counts(CLIENT, self.db)['detections'], 1)
        with db_connect(self.db) as conn:
            evidence = conn.execute('SELECT COUNT(*) FROM threat_detection_evidence').fetchone()[0]
        self.assertGreaterEqual(evidence, 5)

    def test_events_from_two_poll_intervals_combine(self):
        self.cycle([event(i) for i in range(3)], START+120)
        self.assertEqual(counts(CLIENT, self.db)['detections'], 0)
        self.cycle([event(i) for i in range(3,5)], START+160)
        self.assertEqual(counts(CLIENT, self.db)['detections'], 1)

    def test_ai_window_does_not_expose_raw_identifiers(self):
        self.cycle([event(0),event(1,'LOGIN_SUCCESS')])
        ref = transform_splunk_event(event(1,'LOGIN_SUCCESS'), CLIENT, KEY)['event_id']
        context = ai_window_for_event(CLIENT, ref, self.db)
        self.assertEqual(len(context['events']), 2)
        self.assertEqual(context['events'][0]['account'], 'A1')
        self.assertEqual(context['events'][0]['source'], 'S1')
        self.assertNotIn('203.0.113.7', str(context))
        self.assertNotIn('a@example.test', str(context))
        self.assertNotIn('_event_ref_map', context)
        self.assertNotIn(ref, str(context))
        self.assertEqual(context['events'][1]['minute_offset'], 0)  # 30 seconds later
        with db_connect(self.db) as conn:
            data = str([dict(x) for x in conn.execute('SELECT * FROM iam_event_records')])
        self.assertNotIn('203.0.113.7', data)
        self.assertNotIn('a@example.test', data)

    def test_client_token_isolation(self):
        x = transform_splunk_event(event(0), CLIENT, KEY)
        y = transform_splunk_event(event(0), CLIENT+1, KEY)
        self.assertNotEqual(x['account_token'], y['account_token'])
        self.assertNotEqual(x['source_token'], y['source_token'])

    def test_bad_record_does_not_advance_checkpoint(self):
        self.cycle([event(0)])
        bad = event(1)
        del bad['_cd']
        def fetch(start, end):
            return [bad]
        with self.assertRaises(ValueError):
            process_once(fetch, client_id=CLIENT, key=KEY, database=self.db,
                         now=START+3600, safety_lag_seconds=0)
        self.assertEqual(checkpoint(CLIENT, self.db), START+100)

    def test_fetch_failure_does_not_advance(self):
        def fetch(start,end):
            raise RuntimeError('outage')
        with self.assertRaises(RuntimeError):
            process_once(fetch, client_id=CLIENT, key=KEY, database=self.db,
                         now=START+3600,safety_lag_seconds=0,backfill_hours=1)
        self.assertIsNone(checkpoint(CLIENT,self.db))

    def test_window_overlap_replay_is_deduplicated(self):
        def fetch(start,end):
            return [event(1)] if start <= START+2 < end else []
        # First call stores the event and saves checkpoint.
        result = process_once(fetch, client_id=CLIENT, key=KEY, database=self.db,
                              now=START+400, backfill_hours=1, safety_lag_seconds=0,
                              slice_seconds=250)
        self.assertEqual(result['new_events'],1)
        # Overlap rereads that same _cd, without creating new events/AI jobs.
        again = process_once(fetch, client_id=CLIENT, key=KEY, database=self.db,
                             now=START+450, safety_lag_seconds=0)
        self.assertEqual(again['new_events'],0)
        self.assertEqual(counts(CLIENT,self.db)['ai_review_pending'],1)

    def test_outside_index_window_prevents_checkpoint(self):
        def fetch(start,end):
            return [event(1,index_time=end+15)]
        with self.assertRaisesRegex(RuntimeError, 'out-of-window'):
            process_once(fetch, client_id=CLIENT, key=KEY, database=self.db,
                         now=START+100, safety_lag_seconds=0, backfill_hours=1)
        self.assertIsNone(checkpoint(CLIENT,self.db))

    def test_key_permissions_and_stability(self):
        path = Path(self.tmp.name) / 'key'
        k = load_key(path)
        self.assertEqual(k, load_key(path))
        self.assertEqual(len(k),32)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_query_has_no_head_100(self):
        self.assertIn('_index_earliest={start}', VET_CLINIC_SEARCH)
        self.assertIn('earliest=0', VET_CLINIC_SEARCH)
        self.assertNotIn('head 100', VET_CLINIC_SEARCH)


if __name__ == '__main__':
    unittest.main()
