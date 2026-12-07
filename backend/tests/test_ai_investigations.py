"""Offline regression/unit tests for AI investigation generation (B-015)."""
import json
import os
import sqlite3
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException, Response

import ai_agent
import client_investigations as investigations
from privacy_scenarios import build_privacy_safe_scenario


ASSESSMENT = {
    "assessment": "Repeated denied access warrants review.",
    "findings": ["Access was denied."],
    "recommended_steps": ["Review authorization records."],
    "limitations": ["No evidence of successful unauthorized access."],
}
SUMMARY = (
    "## Assessment\nRepeated denied access warrants review."
    "\n\n## Key Findings\n- Access was denied."
    "\n\n## Recommended Next Steps\n- Review authorization records."
    "\n\n## Limitations\n- No evidence of successful unauthorized access."
)


class EventInvestigationAgentTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        env = patch.dict(os.environ, {"OPENAI_API_KEY": "offline-test-key"})
        env.start()
        self.addCleanup(env.stop)
        client = patch.object(ai_agent, "AsyncOpenAI")
        self.client = client.start()
        self.addCleanup(client.stop)
        self.create = AsyncMock(return_value=SimpleNamespace(
            output_text=json.dumps(ASSESSMENT)
        ))
        self.client.return_value.responses.create = self.create
        self.scenario = build_privacy_safe_scenario({
            "event_type": "UNAUTHORIZED_ACCESS", "status": "DENIED",
            "username": "synthetic-user", "source_ip": "192.0.2.10",
            "description": "private synthetic log",
        })

    async def test_generates_structured_assessment_from_sanitized_event(self):
        result = await ai_agent.investigate_event(self.scenario)
        self.assertEqual(result, SUMMARY)
        self.create.assert_awaited_once()
        request = self.create.await_args.kwargs
        self.assertEqual(json.loads(request["input"]), self.scenario)
        self.assertEqual(json.loads(request["input"])["event_result"], "DENIED")
        for value in ("synthetic-user", "192.0.2.10", "private synthetic log"):
            self.assertNotIn(value, request["input"])
        self.assertIs(request["store"], False)
        self.assertEqual(request["text"]["format"]["type"], "json_schema")
        self.assertIs(request["text"]["format"]["strict"], True)

    async def test_rejects_malformed_ai_response(self):
        self.create.return_value = SimpleNamespace(output_text="not JSON")
        with self.assertRaisesRegex(RuntimeError, "Invalid structured AI response"):
            await ai_agent.investigate_event(self.scenario)
        self.create.assert_awaited_once()

    async def test_rejects_empty_ai_response(self):
        self.create.return_value = SimpleNamespace(output_text="")
        with self.assertRaisesRegex(RuntimeError, "No investigation text returned"):
            await ai_agent.investigate_event(self.scenario)
        self.create.assert_awaited_once()


class DetectionInvestigationWorkflowTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        self.addCleanup(self.db.close)
        # Minimal isolated schema for the real investigation handler's SQL.
        self.db.executescript("""
            CREATE TABLE investigation_cases (
                id INTEGER PRIMARY KEY, user_id INTEGER, client_id INTEGER,
                event_id TEXT, detection_id TEXT, event_snapshot TEXT,
                status TEXT, ai_result TEXT, ai_state TEXT,
                ai_started_at INTEGER, ai_generation_token TEXT, ai_updated_at TEXT
            );
            INSERT INTO investigation_cases
                (id, user_id, client_id, event_id, detection_id, event_snapshot,
                 status, ai_state)
            VALUES (1, 7, 2, 'evt-test', 'det-test', '{}', 'investigating', 'idle');
        """)
        self.user = {"id": 7, "role": "analyst"}
        self.context = {"detection_id": "det-test", "severity": "HIGH"}
        self.response = Response()
        self.mock_dependency("get_connection", return_value=self.db)
        self.mock_dependency("check_request_origin")
        self.mock_dependency("get_authorized_client", return_value={"id": 2})
        self.build = self.mock_dependency("build_detection_ai_context", return_value=self.context)
        self.enrich = self.mock_dependency("enrich_detection_ip_context", return_value=self.context)
        self.generate = self.mock_dependency("investigate_detection", new=AsyncMock(return_value=SUMMARY))
        self.legacy = self.mock_dependency("investigate_event", new=AsyncMock())
        env = patch.dict(os.environ, {"THREATLENS_AI_SEVERITY_REVIEWS_ENABLED": "0"})
        env.start()
        self.addCleanup(env.stop)

    def mock_dependency(self, name, **kwargs):
        patcher = patch.object(investigations, name, **kwargs)
        mocked = patcher.start()
        self.addCleanup(patcher.stop)
        return mocked

    async def run_investigation(self, *, regenerate=False, user=None):
        return await investigations.investigate_client_event(
            client_id=2,
            payload=investigations.InvestigationRequest(event_id="evt-test", regenerate=regenerate),
            request=SimpleNamespace(),
            response=self.response,
            user=self.user if user is None else user,
        )

    def row(self):
        return self.db.execute("SELECT * FROM investigation_cases WHERE id = 1").fetchone()

    def save_existing(self):
        with self.db:
            self.db.execute("UPDATE investigation_cases SET ai_result = ?, ai_state = 'complete' WHERE id = 1", (SUMMARY,))

    async def test_detection_investigation_generates_and_persists_summary(self):
        result = await self.run_investigation()
        self.build.assert_called_once_with(2, "det-test")
        self.enrich.assert_called_once_with(self.context, 2, "det-test", self.user)
        self.generate.assert_awaited_once_with(self.context)
        self.legacy.assert_not_awaited()
        self.assertEqual(result["investigation"], SUMMARY)
        self.assertEqual(result["source"], "persisted_detection_evidence")
        self.assertIs(result["cached"], False)
        self.assertEqual(result["case_id"], 1)
        self.assertEqual(self.response.headers["Cache-Control"], "no-store")
        row = self.row()
        self.assertEqual(row["ai_result"], SUMMARY)
        self.assertEqual(row["ai_state"], "complete")
        self.assertIsNone(row["ai_generation_token"])
        self.assertIsNone(row["ai_started_at"])
        self.assertIsNotNone(row["ai_updated_at"])

    async def test_saved_summary_is_returned_without_regeneration(self):
        self.save_existing()
        result = await self.run_investigation()
        self.assertEqual(result["investigation"], SUMMARY)
        self.assertEqual(result["source"], "saved_case_analysis")
        self.assertIs(result["cached"], True)
        self.generate.assert_not_awaited()
        self.build.assert_not_called()
        self.assertEqual(self.row()["ai_state"], "complete")

    async def test_failed_regeneration_preserves_previous_summary(self):
        self.save_existing()
        self.generate.side_effect = RuntimeError("synthetic AI service error")
        with self.assertRaises(HTTPException) as raised:
            await self.run_investigation(regenerate=True)
        self.assertEqual(raised.exception.status_code, 502)
        self.assertEqual(raised.exception.detail, "AI investigation unavailable")
        self.generate.assert_awaited_once_with(self.context)
        row = self.row()
        self.assertEqual(row["ai_result"], SUMMARY)
        self.assertEqual(row["ai_state"], "complete")
        self.assertIsNone(row["ai_generation_token"])
        self.assertIsNone(row["ai_started_at"])

    async def test_unassigned_analyst_cannot_generate_summary(self):
        with self.assertRaises(HTTPException) as raised:
            await self.run_investigation(user={"id": 8, "role": "analyst"})
        self.assertEqual(raised.exception.status_code, 403)
        self.generate.assert_not_awaited()
        self.legacy.assert_not_awaited()
        self.assertIsNone(self.row()["ai_result"])
        self.assertEqual(self.row()["ai_state"], "idle")


if __name__ == "__main__":
    unittest.main()
