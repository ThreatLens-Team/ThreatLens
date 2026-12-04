"""Offline tests for Phase 7 geographic evidence validation."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from detection_geo import validate_geo_evidence


class TestGeographicEvidence(unittest.TestCase):

    def test_valid_public_ip(self):
        result = validate_geo_evidence(
            "8.8.8.8", "United States", trusted_source=True
        )
        self.assertEqual(result["country"], "United States")
        self.assertEqual(result["geo_status"], "VERIFIED")

    def test_untrusted_source(self):
        result = validate_geo_evidence("8.8.8.8", "United States")
        self.assertEqual(result["geo_status"], "UNVERIFIED_SOURCE")
        self.assertIsNone(result["country"])

    def test_localhost(self):
        result = validate_geo_evidence(
            "127.0.0.1", "United States", trusted_source=True
        )
        self.assertEqual(result["geo_status"], "NON_PUBLIC_IP")

    def test_private_ip(self):
        result = validate_geo_evidence(
            "192.168.1.10", "United States", trusted_source=True
        )
        self.assertEqual(result["geo_status"], "NON_PUBLIC_IP")

    def test_reserved_ip(self):
        result = validate_geo_evidence(
            "192.0.2.1", "United States", trusted_source=True
        )
        self.assertEqual(result["geo_status"], "NON_PUBLIC_IP")

    def test_missing_ip(self):
        result = validate_geo_evidence(
            None, "United States", trusted_source=True
        )
        self.assertEqual(result["geo_status"], "MISSING_IP")

    def test_invalid_ip(self):
        result = validate_geo_evidence(
            "invalid", "United States", trusted_source=True
        )
        self.assertEqual(result["geo_status"], "INVALID_IP")

    def test_missing_country(self):
        result = validate_geo_evidence(
            "8.8.8.8", None, trusted_source=True
        )
        self.assertEqual(result["geo_status"], "LOCATION_UNKNOWN")

    def test_invalid_country(self):
        result = validate_geo_evidence(
            "8.8.8.8", "<script>", trusted_source=True
        )
        self.assertEqual(result["geo_status"], "LOCATION_UNKNOWN")

    def test_ipv4_mapped_ipv6(self):
        result = validate_geo_evidence(
            "::ffff:127.0.0.1", "United States",
            trusted_source=True
        )
        self.assertEqual(result["geo_status"], "NON_PUBLIC_IP")

    def test_public_ipv6(self):
        result = validate_geo_evidence(
            "2001:4860:4860::8888", "United States",
            trusted_source=True
        )
        self.assertEqual(result["geo_status"], "VERIFIED")

    def test_no_raw_ip_in_output(self):
        result = validate_geo_evidence(
            "8.8.8.8", "United States", trusted_source=True
        )
        self.assertNotIn("8.8.8.8", str(result))
        self.assertEqual(
            set(result.keys()), {"country", "geo_status"}
        )


if __name__ == "__main__":
    unittest.main()
