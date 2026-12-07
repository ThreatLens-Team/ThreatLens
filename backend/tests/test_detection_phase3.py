"""Offline Phase 3 tests: no API, Splunk, email, or production DB."""
import json
import tempfile
import unittest
from pathlib import Path

from detection_ai import (
    OpenAIAnomalyReviewer, adjudicate, validate_model_reply, validate_outbound,
)
from detection_ai_store import (
    complete_review, initialize_ai, pending_jobs, review_context, review_stats,
)
from detection_ai_worker import screen_batch
from detection_store import (
    db_connect, list_detections, save_chunk_and_advance, transform_splunk_event,
)

CLIENT = 123
BASE = 1800000000
KEY = b'0123456789abcdefghijklmnopqrstuvwxyz'


def raw(i, event_type, email='test@example.com', ip='203.0.113.20', offset=0):
    return {
        '_cd': f'11:{i}', 'tl_index_epoch': BASE + 100 + i,
        'tl_event_epoch': BASE + i * 40 + offset,
        'event_type': event_type,
        'result': 'FAILURE' if event_type == 'LOGIN_FAILURE' else 'SUCCESS',
        'email': email, 'source_ip': ip,
    }


def normal():
    return dict(assessment='none', severity='NONE', reason_code='NO_CONCERN',
                confidence='high', evidence_refs=[])


def suspicious(refs, severity='HIGH', reason='UNUSUAL_EVENT_SEQUENCE'):
    return dict(assessment='suspicious', severity=severity, reason_code=reason,
                confidence='high', evidence_refs=refs)


class Phase3Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Path(self.temp.name) / 'state.sqlite3'
        initialize_ai(self.db)

    def tearDown(self):
        self.temp.cleanup()

    def add(self, types, client=CLIENT):
        events = [transform_splunk_event(raw(i, kind), client, KEY) for i, kind in enumerate(types)]
        save_chunk_and_advance(client, events, BASE + 1000, self.db)
        return [e['event_id'] for e in events]

    def test_one_pending_item_for_every_event_not_just_rule_alerts(self):
        self.add(['LOGIN_SUCCESS', 'LOGOUT', 'PASSWORD_RESET'])
        self.assertEqual(review_stats(self.db)['pending'], 3)
        self.assertEqual(pending_jobs(self.db), [(CLIENT, e) for e in
            self._refs(CLIENT)])

    def _refs(self, client):
        with db_connect(self.db) as conn:
            return [r['event_id'] for r in conn.execute(
                'SELECT event_id FROM ai_review_queue WHERE client_id=? ORDER BY rowid', (client,))]

    def test_sanitized_payload_excludes_raw_and_local_mapping(self):
        refs = self.add(['PASSWORD_RESET', 'LOGIN_SUCCESS', 'ROLE_CHANGE'])
        outbound, amap = review_context(CLIENT, refs[-1], self.db)
        serialized = json.dumps(outbound)
        self.assertNotIn('test@example.com', serialized)
        self.assertNotIn('203.0.113.20', serialized)
        self.assertNotIn('_event_ref_map', serialized)
        for ref in refs:
            self.assertNotIn(ref, serialized)
        self.assertEqual(len(outbound['events']), 3)
        self.assertIn(outbound['anchor_ref'], amap)

    def test_valid_normal_review_consumes_queue_without_alert(self):
        ref = self.add(['LOGIN_SUCCESS'])[0]
        out, mapping = review_context(CLIENT, ref, self.db)
        result = complete_review(CLIENT, ref, out, mapping, normal(), 'fake-model', self.db)
        self.assertTrue(result['new_review'])
        self.assertEqual(result['severity'], 'NONE')
        self.assertEqual(list_detections(CLIENT, self.db), [])
        self.assertEqual(review_stats(self.db)['completed'], 1)

    def test_strange_sequence_validated_and_alert_persisted(self):
        refs = self.add(['PASSWORD_RESET', 'LOGIN_SUCCESS', 'ROLE_CHANGE'])
        outbound, mapping = review_context(CLIENT, refs[-1], self.db)
        proposal = suspicious([e['ref'] for e in outbound['events']])
        result = complete_review(CLIENT, refs[-1], outbound, mapping, proposal, 'fake-model', self.db)
        self.assertEqual(result['severity'], 'HIGH')
        self.assertTrue(result['new_detection'])
        alerts = list_detections(CLIENT, self.db)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]['detection_type'], 'AI_SUSPICIOUS_ACTIVITY')
        self.assertNotIn('T1110', str(alerts))
        self.assertIn('analyst review required', alerts[0]['explanation'])
        with db_connect(self.db) as conn:
            count = conn.execute('SELECT COUNT(*) FROM threat_detection_evidence').fetchone()[0]
        self.assertEqual(count, 3)

    def test_model_cannot_cite_nonexistent_event(self):
        refs = self.add(['LOGIN_FAILURE', 'ROLE_CHANGE'])
        out, mapping = review_context(CLIENT, refs[-1], self.db)
        with self.assertRaisesRegex(ValueError, 'unavailable'):
            complete_review(CLIENT, refs[-1], out, mapping,
                            suspicious(['e999', out['anchor_ref']]), 'fake-model', self.db)
        self.assertEqual(review_stats(self.db)['completed'], 0)

    def test_must_reference_anchor_not_only_historical_events(self):
        refs = self.add(['PASSWORD_RESET', 'ROLE_CHANGE'])
        out, mapping = review_context(CLIENT, refs[-1], self.db)
        other = next(x for x in mapping if x != out['anchor_ref'])
        with self.assertRaisesRegex(ValueError, 'anchor'):
            complete_review(CLIENT, refs[-1], out, mapping, suspicious([other]), 'fake-model', self.db)

    def test_extra_outbound_data_rejected(self):
        refs = self.add(['ROLE_CHANGE'])
        out, mapping = review_context(CLIENT, refs[0], self.db)
        out['source_ip'] = '203.0.113.20'
        with self.assertRaisesRegex(ValueError, 'outbound'):
            validate_outbound(out)

    def test_normal_only_logins_cannot_become_ai_alert(self):
        refs = self.add(['LOGIN_SUCCESS','LOGOUT'])
        out, mapping = review_context(CLIENT, refs[-1], self.db)
        got = complete_review(CLIENT, refs[-1], out, mapping,
                              suspicious([e['ref'] for e in out['events']]), 'fake-model', self.db)
        self.assertEqual(got['severity'], 'NONE')
        self.assertEqual(list_detections(CLIENT, self.db), [])

    def test_high_severity_caps_without_corroboration(self):
        refs = self.add(['LOGIN_FAILURE', 'LOGIN_FAILURE','LOGIN_FAILURE'])
        out, mapping = review_context(CLIENT, refs[-1], self.db)
        got = complete_review(CLIENT, refs[-1], out, mapping,
                              suspicious([e['ref'] for e in out['events']]), 'fake-model', self.db)
        self.assertEqual(got['severity'], 'MEDIUM')

    def test_lone_sensitive_event_is_low_at_most(self):
        refs = self.add(['ROLE_CHANGE'])
        out, mapping = review_context(CLIENT, refs[-1], self.db)
        got = complete_review(CLIENT, refs[-1], out, mapping,
                              suspicious([out['anchor_ref']]), 'fake-model', self.db)
        self.assertEqual(got['severity'], 'LOW')

    def test_second_completion_is_idempotent(self):
        refs = self.add(['ROLE_CHANGE'])
        out, mapping = review_context(CLIENT, refs[-1], self.db)
        first = complete_review(CLIENT, refs[-1], out, mapping,
                                suspicious([out['anchor_ref']]), 'fake-model', self.db)
        again = complete_review(CLIENT, refs[-1], out, mapping,
                                suspicious([out['anchor_ref']]), 'fake-model', self.db)
        self.assertTrue(first['new_review'])
        self.assertFalse(again['new_review'])
        self.assertEqual(len(list_detections(CLIENT,self.db)), 1)

    def test_failed_review_preserves_queue(self):
        self.add(['LOGIN_SUCCESS'])
        class Broken:
            def review(self, payload):
                raise RuntimeError('network down')
        with self.assertRaisesRegex(RuntimeError, 'network down'):
            screen_batch(Broken(), self.db)
        self.assertEqual(review_stats(self.db)['pending'], 1)

    def test_all_events_reviewed_with_mock_reviewer(self):
        self.add(['LOGIN_SUCCESS','PASSWORD_RESET','ROLE_CHANGE'])
        class Fake:
            model = 'offline-fake'
            def review(self, payload):
                return normal()
        done = screen_batch(Fake(), self.db, 10)
        self.assertEqual(done['reviewed'], 3)
        self.assertEqual(done['pending'], 0)
        self.assertEqual(done['completed'], 3)

    def test_rule_detection_is_not_duplicated_by_ai(self):
        refs = self.add(['LOGIN_FAILURE'] * 5)
        original = list_detections(CLIENT, self.db)
        self.assertEqual(len(original), 1)
        self.assertEqual(original[0]['detection_type'], 'REPEATED_LOGIN_FAILURES')
        out, mapping = review_context(CLIENT, refs[-1], self.db)
        got = complete_review(CLIENT, refs[-1], out, mapping,
                              suspicious([e['ref'] for e in out['events']]), 'fake-model', self.db)
        self.assertFalse(got['new_detection'])
        self.assertEqual(len(list_detections(CLIENT, self.db)), 1)
        self.assertEqual(got['detection_id'], original[0]['detection_id'])

    def test_openai_request_contract_uses_sanitized_payload_and_store_false(self):
        refs = self.add(['PASSWORD_RESET', 'ROLE_CHANGE'])
        outbound, _ = review_context(CLIENT, refs[-1], self.db)
        observed = {}
        class FakeResponses:
            def create(self, **kwargs):
                observed.update(kwargs)
                class Response:
                    status = 'completed'
                    output_text = json.dumps(normal())
                return Response()
        class FakeClient:
            responses = FakeResponses()
        reviewer = OpenAIAnomalyReviewer.__new__(OpenAIAnomalyReviewer)
        reviewer.client = FakeClient()
        reviewer.model = 'offline-model'
        self.assertEqual(reviewer.review(outbound)['severity'], 'NONE')
        self.assertFalse(observed['store'])
        self.assertEqual(observed['text']['format']['type'], 'json_schema')
        self.assertNotIn('test@example.com', observed['input'])
        self.assertNotIn('203.0.113.20', observed['input'])
        self.assertNotIn(refs[-1], observed['input'])

    def test_client_evidence_isolated(self):
        a = self.add(['ROLE_CHANGE'], CLIENT)[0]
        b = self.add(['ROLE_CHANGE'], CLIENT+1)[0]
        self.assertEqual(a, b)  # Same _cd, different client: isolated by client ID.
        out, mapping = review_context(CLIENT, a, self.db)
        result = complete_review(CLIENT, a, out, mapping,
                                 suspicious([out['anchor_ref']]), 'fake-model', self.db)
        self.assertEqual(result['severity'], 'LOW')
        self.assertEqual(review_stats(self.db)['pending'], 1)
        self.assertEqual(len(list_detections(CLIENT+1, self.db)), 0)


if __name__ == '__main__':
    unittest.main()
