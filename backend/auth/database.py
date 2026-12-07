import sqlite3
from pathlib import Path

DATABASE_PATH = Path(__file__).resolve().parent.parent / "db.sqlite3"


def get_connection():
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def initialize_database():
    with get_connection() as connection:

        # Existing authentication tables
        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL
                    CHECK(role IN ('admin', 'analyst')),
                is_active INTEGER NOT NULL DEFAULT 1
                    CHECK(is_active IN (0, 1)),
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id)
                    REFERENCES users(id)
                    ON DELETE CASCADE
            )
        """)


        # ------------------------------------------
        # Secure Analyst Invitations
        # ------------------------------------------

        connection.execute("""
            CREATE TABLE IF NOT EXISTS analyst_invitations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,

                email TEXT NOT NULL COLLATE NOCASE
                    CHECK(length(email) BETWEEN 3 AND 254),

                token_hash TEXT NOT NULL UNIQUE
                    CHECK(length(token_hash) = 64),

                invited_by INTEGER NOT NULL,

                created_at TEXT NOT NULL
                    DEFAULT CURRENT_TIMESTAMP,

                expires_at TEXT NOT NULL,

                used_at TEXT,

                revoked_at TEXT,

                activated_user_id INTEGER UNIQUE,

                delivery_status TEXT NOT NULL
                    DEFAULT 'pending'
                    CHECK(delivery_status IN (
                        'pending',
                        'sent',
                        'failed'
                    )),

                sent_at TEXT,

                CHECK(expires_at > created_at),

                CHECK(
                    used_at IS NULL
                    OR revoked_at IS NULL
                ),

                CHECK(
                    (used_at IS NULL
                        AND activated_user_id IS NULL)
                    OR
                    (used_at IS NOT NULL
                        AND activated_user_id IS NOT NULL)
                ),

                FOREIGN KEY (invited_by)
                    REFERENCES users(id)
                    ON DELETE RESTRICT,

                FOREIGN KEY (activated_user_id)
                    REFERENCES users(id)
                    ON DELETE RESTRICT
            )
        """)

        # Prevent multiple outstanding invitations
        # for the same email address.
        # Expired invitations must be retired before
        # issuing replacement invitations.

        connection.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS
                idx_analyst_invitations_outstanding_email
            ON analyst_invitations(email)
            WHERE used_at IS NULL
              AND revoked_at IS NULL
        """)

        # Support efficient invitation listing and
        # expiration checks.

        connection.execute("""
            CREATE INDEX IF NOT EXISTS
                idx_analyst_invitations_expiration
            ON analyst_invitations(expires_at)
        """)


        # Invitation endpoint rate limiting.
        connection.execute("""
            CREATE TABLE IF NOT EXISTS invitation_rate_limits (
                scope TEXT NOT NULL,
                window_start INTEGER NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0
                    CHECK(attempts >= 0),

                PRIMARY KEY (scope, window_start)
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS
                idx_invitation_rate_limits_window
            ON invitation_rate_limits(window_start)
        """)

        # Client companies monitored by ThreatLens.
        connection.execute("""
            CREATE TABLE IF NOT EXISTS clients (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                is_active INTEGER NOT NULL DEFAULT 1
                    CHECK(is_active IN (0, 1)),
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Assign analysts to specific clients.
        connection.execute("""
            CREATE TABLE IF NOT EXISTS analyst_client_assignments (
                user_id INTEGER NOT NULL,
                client_id INTEGER NOT NULL,
                assigned_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

                PRIMARY KEY (user_id, client_id),

                FOREIGN KEY (user_id)
                    REFERENCES users(id)
                    ON DELETE CASCADE,

                FOREIGN KEY (client_id)
                    REFERENCES clients(id)
                    ON DELETE CASCADE
            )
        """)

        # Existing investigation cases.
        # Each case belongs to one analyst and one client.
        connection.execute("""
            CREATE TABLE IF NOT EXISTS investigation_cases (
                id INTEGER PRIMARY KEY AUTOINCREMENT,

                user_id INTEGER NOT NULL,
                client_id INTEGER NOT NULL,
                event_id TEXT NOT NULL,
                event_snapshot TEXT NOT NULL,

                status TEXT NOT NULL DEFAULT 'investigating'
                    CHECK(status IN (
                        'investigating',
                        'review',
                        'verified'
                    )),

                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

                UNIQUE(client_id, event_id),

                FOREIGN KEY (user_id)
                    REFERENCES users(id)
                    ON DELETE CASCADE,

                FOREIGN KEY (client_id)
                    REFERENCES clients(id)
                    ON DELETE CASCADE
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_investigation_cases_owner
            ON investigation_cases(user_id, client_id, status)
        """)

        # Existing persistent AI investigation storage.
        # Add missing columns without deleting existing cases.
        ai_columns = {
            "ai_result": "TEXT",
            "ai_state": (
                "TEXT NOT NULL DEFAULT 'idle' "
                "CHECK(ai_state IN ("
                "'idle', 'generating', 'complete', 'failed'))"
            ),
            "ai_generation_token": "TEXT",
            "ai_started_at": "INTEGER",
            "ai_updated_at": "TEXT",
        }

        existing_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(investigation_cases)"
            ).fetchall()
        }

        for column_name, column_definition in ai_columns.items():
            if column_name not in existing_columns:
                connection.execute(
                    f"ALTER TABLE investigation_cases "
                    f"ADD COLUMN {column_name} {column_definition}"
                )


        # Detection-based investigations.
        # Preserve all existing event-based cases and reports.
        case_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(investigation_cases)"
            ).fetchall()
        }

        if "detection_id" not in case_columns:
            connection.execute(
                "ALTER TABLE investigation_cases "
                "ADD COLUMN detection_id TEXT"
            )

        connection.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS
                idx_investigation_cases_detection
            ON investigation_cases(client_id, detection_id)
            WHERE detection_id IS NOT NULL
        """)

        # ------------------------------------------
        # Assessment Report Workflow
        # ------------------------------------------

        # One editable assessment report per investigation.
        # This is separate from the original AI output.
        connection.execute("""
            CREATE TABLE IF NOT EXISTS assessment_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,

                case_id INTEGER NOT NULL UNIQUE,

                draft_assessment TEXT NOT NULL DEFAULT '',
                draft_findings TEXT NOT NULL DEFAULT '',
                draft_recommendations TEXT NOT NULL DEFAULT '',
                analyst_notes TEXT NOT NULL DEFAULT '',

                status TEXT NOT NULL DEFAULT 'draft'
                    CHECK(status IN (
                        'draft',
                        'submitted',
                        'approved',
                        'needs_revision'
                    )),

                revision_number INTEGER NOT NULL DEFAULT 0
                    CHECK(revision_number >= 0),

                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

                FOREIGN KEY (case_id)
                    REFERENCES investigation_cases(id)
                    ON DELETE CASCADE
            )
        """)

        # Preserve each submitted version and its review decision.
        # Submitted content should not be overwritten by the API.
        connection.execute("""
            CREATE TABLE IF NOT EXISTS assessment_report_versions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,

                report_id INTEGER NOT NULL,
                revision_number INTEGER NOT NULL
                    CHECK(revision_number > 0),

                submitted_assessment TEXT NOT NULL,
                submitted_findings TEXT NOT NULL,
                submitted_recommendations TEXT NOT NULL,
                submitted_notes TEXT NOT NULL,

                ai_result_snapshot TEXT,

                submitted_by INTEGER,
                submitted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

                decision TEXT NOT NULL DEFAULT 'pending'
                    CHECK(decision IN (
                        'pending',
                        'approved',
                        'needs_revision'
                    )),

                reviewer_id INTEGER,
                reviewed_at TEXT,
                feedback TEXT,

                UNIQUE(report_id, revision_number),

                FOREIGN KEY (report_id)
                    REFERENCES assessment_reports(id)
                    ON DELETE CASCADE,

                FOREIGN KEY (submitted_by)
                    REFERENCES users(id)
                    ON DELETE SET NULL,

                FOREIGN KEY (reviewer_id)
                    REFERENCES users(id)
                    ON DELETE SET NULL
            )
        """)

        # Help the administrator retrieve pending and
        # previously reviewed assessments efficiently.
        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_assessment_reports_status
            ON assessment_reports(status)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_assessment_versions_report
            ON assessment_report_versions(
                report_id,
                revision_number
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_assessment_versions_decision
            ON assessment_report_versions(decision)
        """)

        # Only one pending submission per report is allowed.
        connection.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_assessment_one_pending
            ON assessment_report_versions(report_id)
            WHERE decision = 'pending'
        """)


        # ------------------------------------------
        # Email Notification Outbox
        # ------------------------------------------

        connection.execute("""
            CREATE TABLE IF NOT EXISTS email_notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,

                report_id INTEGER NOT NULL,
                revision_number INTEGER NOT NULL
                    CHECK(revision_number > 0),

                recipient_id INTEGER NOT NULL,

                notification_type TEXT NOT NULL
                    CHECK(notification_type IN (
                        'assessment_submitted',
                        'assessment_resubmitted',
                        'revision_requested',
                        'assessment_approved'
                    )),

                status TEXT NOT NULL DEFAULT 'pending'
                    CHECK(status IN (
                        'pending',
                        'processing',
                        'sent',
                        'failed',
                        'skipped'
                    )),

                attempts INTEGER NOT NULL DEFAULT 0
                    CHECK(attempts >= 0),

                created_at TEXT NOT NULL
                    DEFAULT CURRENT_TIMESTAMP,

                updated_at TEXT NOT NULL
                    DEFAULT CURRENT_TIMESTAMP,

                next_retry_at TEXT NOT NULL
                    DEFAULT CURRENT_TIMESTAMP,

                processing_started_at TEXT,
                sent_at TEXT,
                last_error TEXT,

                UNIQUE(
                    report_id,
                    revision_number,
                    recipient_id,
                    notification_type
                ),

                FOREIGN KEY (report_id, revision_number)
                    REFERENCES assessment_report_versions(
                        report_id, revision_number
                    )
                    ON DELETE CASCADE,

                FOREIGN KEY (recipient_id)
                    REFERENCES users(id)
                    ON DELETE CASCADE
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_email_notifications_queue
            ON email_notifications(status, next_retry_at)
        """)

        connection.commit()
