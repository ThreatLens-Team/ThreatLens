import sqlite3
import tempfile
import unittest
from pathlib import Path

from detection_store import (
    initialize,
    transform_splunk_event,
    save_chunk_and_advance,
)

BASE = 1796340000
KEY = b"T" * 32


def login(ref, seconds, ip, country, trusted=False):
    return transform_splunk_event({
        "_cd": ref,
        "tl_index_epoch": BASE + seconds,
        "tl_event_epoch": BASE + seconds,
        "event_type": "LOGIN_SUCCESS",
        "result": "SUCCESS",
        "email": "synthetic@example.invalid",
        "source_ip": ip,
        "Country": country,
    }, 1, KEY, trusted_source=trusted)


class GeographicIntegrationTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Path(self.temp.name) / "test.sqlite3"
        initialize(self.db)

    def tearDown(self):
        self.temp.cleanup()

    def process(self, events):
        return save_chunk_and_advance(
            1, events, BASE + 300, path=self.db
        )

    def detection_count(self):
        with sqlite3.connect(self.db) as conn:
            return conn.execute(
                "SELECT COUNT(*) FROM threat_detections"
            ).fetchone()[0]

    def test_verified_cross_country_detection(self):
        events = [
            login("E1", 0, "8.8.8.8", "United States", True),
            login("E2", 120, "9.9.9.9", "Germany", True),
        ]

        result = self.process(events)

        self.assertEqual(result["new_events"], 2)
        self.assertEqual(result["new_detections"], 1)

        with sqlite3.connect(self.db) as conn:
            detection = conn.execute("""
                SELECT detection_type, severity
                FROM threat_detections
            """).fetchone()

            evidence = conn.execute("""
                SELECT COUNT(*)
                FROM threat_detection_evidence
            """).fetchone()[0]

        self.assertEqual(
            detection,
            ("RAPID_CROSS_COUNTRY_LOGINS", "MEDIUM")
        )
        self.assertEqual(evidence, 2)

    def test_duplicate_processing_prevented(self):
        events = [
            login("E1", 0, "8.8.8.8", "United States", True),
            login("E2", 120, "9.9.9.9", "Germany", True),
        ]

        self.process(events)
        duplicate = self.process(events)

        self.assertEqual(duplicate["new_events"], 0)
        self.assertEqual(duplicate["new_detections"], 0)
        self.assertEqual(self.detection_count(), 1)

    def test_two_unverified_countries_rejected(self):
        events = [
            login("E1", 0, "8.8.8.8", "United States"),
            login("E2", 120, "9.9.9.9", "Germany"),
        ]

        result = self.process(events)

        self.assertEqual(result["new_detections"], 0)
        self.assertEqual(self.detection_count(), 0)

    def test_mixed_trust_rejected(self):
        events = [
            login("E1", 0, "8.8.8.8", "United States", True),
            login("E2", 120, "9.9.9.9", "Germany", False),
        ]

        result = self.process(events)

        self.assertEqual(result["new_detections"], 0)
        self.assertEqual(self.detection_count(), 0)

    def test_localhost_rejected(self):
        events = [
            login("E1", 0, "127.0.0.1", "United States", True),
            login("E2", 120, "9.9.9.9", "Germany", True),
        ]

        result = self.process(events)

        self.assertEqual(result["new_detections"], 0)
        self.assertEqual(self.detection_count(), 0)


if __name__ == "__main__":
    unittest.main()
