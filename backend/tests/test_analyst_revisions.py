"""The revision alert API must never mix analyst identities or clients."""

import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException, Response

import assessment_reports


class AnalystRevisionRequestTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.path = Path(self.tempdir.name) / "reviews.sqlite3"
        with self.connection() as db:
            db.executescript("""
                CREATE TABLE clients (id INTEGER PRIMARY KEY, name TEXT, is_active INTEGER);
                CREATE TABLE analyst_client_assignments (user_id INTEGER, client_id INTEGER);
                CREATE TABLE investigation_cases (
                    id INTEGER PRIMARY KEY, user_id INTEGER, client_id INTEGER,
                    event_id TEXT, event_snapshot TEXT, status TEXT
                );
                CREATE TABLE assessment_reports (
                    id INTEGER PRIMARY KEY, case_id INTEGER,
                    status TEXT, revision_number INTEGER
                );
                CREATE TABLE assessment_report_versions (
                    report_id INTEGER, revision_number INTEGER, submitted_by INTEGER,
                    decision TEXT, feedback TEXT, reviewed_at TEXT
                );
                INSERT INTO clients VALUES (10,'Vet Clinic',1), (20,'Other Client',1);
                INSERT INTO analyst_client_assignments VALUES (1,10), (2,10);
                INSERT INTO investigation_cases VALUES
                    (101,1,10,'EVT-1','{"event_type":"LOGIN_FAILURE"}','investigating'),
                    (202,2,10,'EVT-2','{"event_type":"ROLE_CHANGE"}','investigating'),
                    (303,1,20,'EVT-3','{"event_type":"LOGIN_FAILURE"}','investigating');
                INSERT INTO assessment_reports VALUES
                    (1001,101,'needs_revision',1),
                    (2002,202,'needs_revision',1),
                    (3003,303,'needs_revision',1);
                INSERT INTO assessment_report_versions VALUES
                    (1001,1,1,'needs_revision','Please add evidence','2026-12-06 23:00:00'),
                    (2002,1,2,'needs_revision','Please confirm access','2026-12-06 23:01:00'),
                    (3003,1,1,'needs_revision','Private client note','2026-12-06 23:02:00');
            """)

        self.db_patch = patch.object(assessment_reports, "get_connection", self.connection)
        self.db_patch.start()
        self.addCleanup(self.db_patch.stop)

    def connection(self):
        db = sqlite3.connect(self.path)
        db.row_factory = sqlite3.Row
        return db

    def fetch_for(self, user_id, role="analyst"):
        response = Response()
        result = assessment_reports.list_my_revision_requests(
            response=response, user={"id": user_id, "role": role}
        )
        self.assertEqual(response.headers.get("Cache-Control"), "no-store")
        return result

    def test_only_original_submitter_sees_their_revision(self):
        first = self.fetch_for(1)
        second = self.fetch_for(2)
        self.assertEqual([r["report_id"] for r in first["revisions"]], [1001])
        self.assertEqual([r["report_id"] for r in second["revisions"]], [2002])
        self.assertNotIn("event_snapshot", first["revisions"][0])
        self.assertEqual(first["revisions"][0]["feedback"], "Please add evidence")

    def test_client_assignment_is_required(self):
        # User 1 owns case 303, but has no current assignment to client 20.
        self.assertNotIn(3003, [r["report_id"] for r in self.fetch_for(1)["revisions"]])
        with self.connection() as db:
            db.execute("INSERT INTO analyst_client_assignments VALUES (1,20)")
        self.assertEqual(len(self.fetch_for(1)["revisions"]), 2)

    def test_resubmission_clears_revision_badge(self):
        with self.connection() as db:
            db.execute("UPDATE assessment_reports SET status='submitted', revision_number=2 WHERE id=1001")
            db.execute("UPDATE investigation_cases SET status='review' WHERE id=101")
            db.execute("INSERT INTO assessment_report_versions VALUES (1001,2,1,'pending',NULL,NULL)")
        self.assertEqual(self.fetch_for(1)["count"], 0)

    def test_administrator_cannot_access_analyst_notifications(self):
        with self.assertRaises(HTTPException) as raised:
            self.fetch_for(1, role="admin")
        self.assertEqual(raised.exception.status_code, 403)


if __name__ == "__main__":
    unittest.main()
