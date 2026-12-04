import unittest

from detection_core import detect_patterns_normalized


BASE = 1800000000


def login(ref, seconds, country, status="VERIFIED",
          account="account-A", result="SUCCESS"):
    return {
        "ref": ref,
        "type": "LOGIN_SUCCESS",
        "result": result,
        "epoch": BASE + seconds,
        "account": account,
        "source": "synthetic-source-" + ref,
        "privilege": "unknown",
        "geo_country": country,
        "geo_status": status,
    }


def geographic_detections(events):
    return [
        detection
        for detection in detect_patterns_normalized(events)
        if detection["detection_type"] == "RAPID_CROSS_COUNTRY_LOGINS"
    ]


class GeographicDetectionTests(unittest.TestCase):

    def test_different_countries_within_five_minutes(self):
        events = [
            login("E1", 0, "United States"),
            login("E2", 120, "Germany"),
        ]
        detections = geographic_detections(events)

        self.assertEqual(len(detections), 1)
        self.assertEqual(detections[0]["severity"], "MEDIUM")
        self.assertEqual(detections[0]["event_ids"], ["E1", "E2"])

    def test_exactly_five_minutes(self):
        events = [
            login("E1", 0, "United States"),
            login("E2", 300, "Germany"),
        ]
        self.assertEqual(len(geographic_detections(events)), 1)

    def test_outside_five_minutes(self):
        events = [
            login("E1", 0, "United States"),
            login("E2", 301, "Germany"),
        ]
        self.assertEqual(geographic_detections(events), [])

    def test_same_country(self):
        events = [
            login("E1", 0, "United States"),
            login("E2", 60, "United States"),
        ]
        self.assertEqual(geographic_detections(events), [])

    def test_country_comparison_case_insensitive(self):
        events = [
            login("E1", 0, "United States"),
            login("E2", 60, "united states"),
        ]
        self.assertEqual(geographic_detections(events), [])

    def test_unverified_location_rejected(self):
        events = [
            login("E1", 0, "United States"),
            login("E2", 60, "Germany", "UNVERIFIED_SOURCE"),
        ]
        self.assertEqual(geographic_detections(events), [])

    def test_missing_country_rejected(self):
        events = [
            login("E1", 0, "United States"),
            login("E2", 60, None),
        ]
        self.assertEqual(geographic_detections(events), [])

    def test_different_accounts_not_correlated(self):
        events = [
            login("E1", 0, "United States", account="account-A"),
            login("E2", 60, "Germany", account="account-B"),
        ]
        self.assertEqual(geographic_detections(events), [])

    def test_failed_login_does_not_trigger(self):
        events = [
            login("E1", 0, "United States"),
            login("E2", 60, "Germany", result="FAILURE"),
        ]
        self.assertEqual(geographic_detections(events), [])

    def test_events_processed_out_of_order(self):
        events = [
            login("E2", 120, "Germany"),
            login("E1", 0, "United States"),
        ]
        self.assertEqual(len(geographic_detections(events)), 1)


if __name__ == "__main__":
    unittest.main()
