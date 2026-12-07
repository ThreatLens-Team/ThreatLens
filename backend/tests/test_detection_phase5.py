"""Phase 5 offline tests: no network or production state touched."""
from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from detection_core import build_privacy_safe_window, ai_payload_from_window, detect_patterns
from detection_store import counts, db_connect, initialize, save_chunk_and_advance, transform_splunk_event

BASE = datetime(2026, 12, 3, 10, tzinfo=timezone.utc)
BASE_EPOCH = int(BASE.timestamp())
KEY = b'0' * 32
CLIENT = 34


def event(i, event_type, minute, *, account='user@example.test', source='198.51.100.9',
          result=None, verified=False, raw_role=None):
    row = {
        'id': f'VC-p5-{i}', 'event_type': event_type,
        'status': result or ('DENIED' if event_type in ('UNAUTHORIZED_ACCESS', 'ACCESS_DENIED') else 'SUCCESS'),
        'timestamp': (BASE + timedelta(minutes=minute)).isoformat(),
        'username': account, 'source_ip': source,
        'description': 'Confidential name and email admin@example.test',
    }
    if verified:
        row.update(account_privilege_verified=True, verified_account_privilege='admin')
    if raw_role is not None:
        row['user_type'] = raw_role
    return row


def types(rows):
    return [r['detection_type'] for r in rows]


class NewRuleTests(unittest.TestCase):
    def test_three_unauthorized_denials_same_account(self):
        events = [event(i, 'UNAUTHORIZED_ACCESS', i) for i in range(3)]
        result = detect_patterns(events)
        self.assertEqual(types(result), ['REPEATED_UNAUTHORIZED_ACCESS'])
        self.assertEqual(result[0]['severity'], 'MEDIUM')
        self.assertEqual(result[0]['event_count'], 3)

    def test_mix_unauthorized_and_access_denied(self):
        events = [event(1, 'UNAUTHORIZED_ACCESS', 0), event(2, 'ACCESS_DENIED', 1),
                  event(3, 'UNAUTHORIZED_ACCESS', 2)]
        self.assertEqual(types(detect_patterns(events)), ['REPEATED_UNAUTHORIZED_ACCESS'])

    def test_one_or_two_denials_not_alerted(self):
        self.assertEqual(detect_patterns([event(i,'UNAUTHORIZED_ACCESS', i) for i in range(2)]), [])

    def test_five_denials_escalate_and_unverified_role_does_not(self):
        rows = [event(i, 'UNAUTHORIZED_ACCESS', i * 0.5, raw_role='admin') for i in range(5)]
        self.assertEqual(detect_patterns(rows)[0]['severity'], 'HIGH')
        self.assertEqual(detect_patterns(rows[:3])[0]['severity'], 'MEDIUM')

    def test_untrusted_role_is_not_admin(self):
        rows = [event(i, 'UNAUTHORIZED_ACCESS', i, raw_role='admin') for i in range(3)]
        self.assertEqual(detect_patterns(rows)[0]['severity'], 'MEDIUM')
        for row in rows:
            row['account_privilege_verified'] = True
            row['verified_account_privilege'] = 'admin'
        self.assertEqual(detect_patterns(rows)[0]['severity'], 'HIGH')

    def test_denials_outside_time_window(self):
        rows = [event(i, 'UNAUTHORIZED_ACCESS', 6 * i) for i in range(3)]
        self.assertEqual(detect_patterns(rows), [])

    def test_denials_do_not_cross_account(self):
        rows = [event(i, 'UNAUTHORIZED_ACCESS', i, account=f'person{i}@example.test') for i in range(5)]
        self.assertEqual(detect_patterns(rows), [])

    def test_post_login_two_denials_same_account_and_source(self):
        rows = [event(0, 'LOGIN_SUCCESS', 0), event(1, 'UNAUTHORIZED_ACCESS', 1),
                event(2, 'UNAUTHORIZED_ACCESS', 3)]
        self.assertEqual(types(detect_patterns(rows)), ['AUTHORIZATION_DENIALS_AFTER_LOGIN'])

    def test_post_login_pattern_stays_single_alert_after_third_denial(self):
        rows = [event(0, 'LOGIN_SUCCESS', 0)]
        rows.extend(event(i, 'UNAUTHORIZED_ACCESS', i) for i in range(1, 5))
        result = detect_patterns(rows)
        self.assertEqual(types(result), ['AUTHORIZATION_DENIALS_AFTER_LOGIN'])
        self.assertEqual(result[0]['event_count'], 5)

    def test_post_login_requires_same_observed_source(self):
        rows = [event(0, 'LOGIN_SUCCESS', 0), event(1, 'UNAUTHORIZED_ACCESS', 1, source='198.51.100.2'),
                event(2, 'UNAUTHORIZED_ACCESS', 2, source='198.51.100.3')]
        self.assertEqual(detect_patterns(rows), [])
        for row in rows:
            row['source_ip'] = '127.0.0.1'
        self.assertEqual(detect_patterns(rows), [])

    def test_post_login_requires_correct_order(self):
        rows = [event(0, 'LOGIN_SUCCESS', 5), event(1, 'UNAUTHORIZED_ACCESS', 1),
                event(2, 'UNAUTHORIZED_ACCESS', 2)]
        self.assertEqual(detect_patterns(rows), [])

    def test_three_creations_one_source(self):
        rows = [event(i, 'ACCOUNT_CREATED', i, account=f'new{i}@example.test') for i in range(3)]
        result = detect_patterns(rows)
        self.assertEqual(types(result), ['POSSIBLE_ACCOUNT_CREATION_BURST'])
        self.assertEqual(result[0]['severity'], 'MEDIUM')
        self.assertEqual(result[0]['_mitre_technique'], 'T1136')

    def test_six_created_accounts_escalate(self):
        rows = [event(i, 'ACCOUNT_CREATED', i, account=f'new{i}@example.test') for i in range(6)]
        self.assertEqual(detect_patterns(rows)[0]['severity'], 'HIGH')

    def test_creation_burst_requires_source_not_distinct_usernames(self):
        rows = [event(i, 'ACCOUNT_CREATED', i, account=f'new{i}@example.test', source='127.0.0.1')
                for i in range(3)]
        self.assertEqual(detect_patterns(rows), [])
        # The username field could be the creator, not the new account.
        rows = [event(i, 'ACCOUNT_CREATED', i, account='same@example.test') for i in range(3)]
        self.assertEqual(types(detect_patterns(rows)), ['POSSIBLE_ACCOUNT_CREATION_BURST'])

    def test_creation_burst_does_not_group_different_sources(self):
        rows = [event(i, 'ACCOUNT_CREATED', i, account=f'new{i}@example.test',
                      source=f'198.51.100.{i+1}') for i in range(3)]
        self.assertEqual(detect_patterns(rows), [])

    def test_creation_burst_time_window_and_success_required(self):
        rows = [event(i, 'ACCOUNT_CREATED', i * 11, account=f'new{i}@example.test') for i in range(3)]
        self.assertEqual(detect_patterns(rows), [])
        rows = [event(i, 'ACCOUNT_CREATED', i, account=f'new{i}@example.test', result='FAILURE')
                for i in range(3)]
        self.assertEqual(detect_patterns(rows), [])

    def test_ai_input_stays_allowlisted_for_new_events(self):
        rows = [event(1, 'ACCOUNT_CREATED', 0, account='secret@example.test'),
                event(2, 'UNAUTHORIZED_ACCESS', 1, account='secret@example.test')]
        safe = ai_payload_from_window(build_privacy_safe_window(rows, 'VC-p5-2'))
        payload = repr(safe)
        for secret in ('secret@example.test', '198.51.100.9', 'VC-p5-2', 'admin@example.test'):
            self.assertNotIn(secret, payload)
        self.assertEqual(len(safe['events']), 2)


class PersistenceIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / 'detection_state.sqlite3'
        initialize(self.db)

    def tearDown(self):
        self.tmp.cleanup()

    def _raw(self, i, event_type, minute, account='person@example.test', source='198.51.100.9', result=None):
        return {
            '_cd': f'155:{i}', 'tl_index_epoch': BASE_EPOCH + i * 20,
            'tl_event_epoch': BASE_EPOCH + minute * 60,
            'event_type': event_type,
            'result': result or ('DENIED' if event_type in ('UNAUTHORIZED_ACCESS', 'ACCESS_DENIED') else 'SUCCESS'),
            'email': account, 'source_ip': source,
        }

    def _batch(self, rows, checkpoint):
        entries = [transform_splunk_event(row, CLIENT, KEY) for row in rows]
        return save_chunk_and_advance(CLIENT, entries, checkpoint, self.db)

    def test_unauthorized_denials_across_poll_intervals(self):
        first = [self._raw(i, 'UNAUTHORIZED_ACCESS', i) for i in range(2)]
        later = [self._raw(2, 'UNAUTHORIZED_ACCESS', 2)]
        self._batch(first, BASE_EPOCH + 120)
        self.assertEqual(counts(CLIENT, self.db)['detections'], 0)
        self._batch(later, BASE_EPOCH + 180)
        self.assertEqual(counts(CLIENT, self.db)['detections'], 1)
        self._batch([self._raw(3,'UNAUTHORIZED_ACCESS',3)], BASE_EPOCH + 200)
        self.assertEqual(counts(CLIENT, self.db)['detections'], 1)
        with db_connect(self.db) as conn:
            refs = conn.execute('SELECT COUNT(*) FROM threat_detection_evidence').fetchone()[0]
        self.assertEqual(refs, 4)

    def test_creation_burst_across_poll_intervals(self):
        first = [self._raw(i, 'ACCOUNT_CREATED', i, f'new{i}@example.test') for i in range(2)]
        third = [self._raw(2, 'ACCOUNT_CREATED', 2, 'new2@example.test')]
        self._batch(first, BASE_EPOCH + 120)
        self._batch(third, BASE_EPOCH + 180)
        self.assertEqual(counts(CLIENT, self.db)['detections'], 1)

    def test_post_login_detection_stable_when_more_denials_arrive(self):
        self._batch([self._raw(0, 'LOGIN_SUCCESS', 0),
                     self._raw(1, 'UNAUTHORIZED_ACCESS', 1),
                     self._raw(2, 'UNAUTHORIZED_ACCESS', 2)], BASE_EPOCH + 120)
        self.assertEqual(counts(CLIENT, self.db)['detections'], 1)
        self._batch([self._raw(3, 'UNAUTHORIZED_ACCESS', 3)], BASE_EPOCH + 180)
        self.assertEqual(counts(CLIENT, self.db)['detections'], 1)


if __name__ == '__main__':
    unittest.main()
