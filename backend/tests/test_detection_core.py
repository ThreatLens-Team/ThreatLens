import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from detection_core import detect_patterns, build_privacy_safe_window, ai_payload_from_window

START = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)


def ev(i, kind, minute, account='person@example.org', source='203.0.113.9'):
    return {
        'id': f'VC-{i}', 'event_type': kind, 'status': 'FAILURE' if kind == 'LOGIN_FAILURE' else 'SUCCESS',
        'timestamp': (START + timedelta(minutes=minute)).isoformat(),
        'username': account, 'source_ip': source,
        'description': 'secret text with user email: private@example.com',
    }


class DetectionCoreTests(unittest.TestCase):
    def test_normal_activity_has_no_detections(self):
        self.assertEqual(detect_patterns([ev(1, 'LOGIN_SUCCESS', 0)]), [])

    def test_five_failures_raise_one_detection(self):
        events = [ev(i, 'LOGIN_FAILURE', i * 0.5) for i in range(5)]
        detections = detect_patterns(events)
        self.assertEqual(len(detections), 1)
        self.assertEqual(detections[0]['detection_type'], 'REPEATED_LOGIN_FAILURES')
        self.assertEqual(detections[0]['severity'], 'MEDIUM')
        self.assertEqual(detections[0]['event_count'], 5)

    def test_spray_correlation_across_accounts(self):
        events = [ev(i, 'LOGIN_FAILURE', i * 0.4, f'user{i}@example.org') for i in range(5)]
        detections = detect_patterns(events)
        self.assertEqual(len(detections), 1)
        self.assertEqual(detections[0]['detection_type'], 'POSSIBLE_PASSWORD_SPRAYING')

    def test_two_separate_failure_bursts_make_two_detections(self):
        first = [ev(i, 'LOGIN_FAILURE', i * 0.5) for i in range(5)]
        second = [ev(i + 5, 'LOGIN_FAILURE', 60 + i * 0.5) for i in range(5)]
        detections = detect_patterns(first + second)
        self.assertEqual(len(detections), 2)

    def test_failure_threshold_requires_same_five_minute_window(self):
        events = [ev(i, 'LOGIN_FAILURE', i * 6) for i in range(5)]
        self.assertEqual(detect_patterns(events), [])

    def test_admin_role_is_not_guessed_from_raw_role(self):
        events = [ev(i, 'LOGIN_FAILURE', i * 0.5) for i in range(5)]
        for event in events:
            event['user_type'] = 'admin'
        detections = detect_patterns(events)
        self.assertEqual(detections[0]['severity'], 'MEDIUM')

    def test_success_after_failures_same_source(self):
        events = [ev(i, 'LOGIN_FAILURE', i) for i in range(3)]
        events.append(ev(4, 'LOGIN_SUCCESS', 3))
        self.assertEqual(detect_patterns(events)[0]['detection_type'], 'SUCCESS_AFTER_FAILURES')

    def test_loopback_not_used_for_spray(self):
        events = [ev(i, 'LOGIN_FAILURE', i * 0.4, f'user{i}@example.org', '127.0.0.1') for i in range(5)]
        self.assertEqual(detect_patterns(events), [])

    def test_ai_window_excludes_sensitive_values_and_raw_ids(self):
        events = [ev(1, 'PASSWORD_RESET', 0), ev(2, 'LOGIN_SUCCESS', 2)]
        safe = ai_payload_from_window(build_privacy_safe_window(events, 'VC-2'))
        data = repr(safe)
        self.assertEqual(len(safe['events']), 2)
        for forbidden in ('private@example.com', 'person@example.org', '203.0.113.9', 'VC-1', 'VC-2', 'secret text'):
            self.assertNotIn(forbidden, data)
        self.assertEqual(safe['events'][0]['account'], safe['events'][1]['account'])

    def test_untimed_events_remain_in_single_event_context(self):
        item = {'id': 'X-1', 'event_type': 'ACCOUNT_CREATED', 'username': 'bob'}
        safe = ai_payload_from_window(build_privacy_safe_window([item], 'X-1'))
        self.assertIsNone(safe['events'][0]['minute_offset'])
        self.assertFalse(safe['evidence_time_available'])


if __name__ == '__main__':
    unittest.main()
