from email_notifications import NOTIFICATION_TEMPLATES


ADMIN_NOTIFICATION_TYPES = {
    "assessment_submitted",
    "assessment_resubmitted",
}

ANALYST_NOTIFICATION_TYPES = {
    "revision_requested",
    "assessment_approved",
}


def get_notification_recipients(
    db,
    report_id,
    notification_type,
):
    """Return eligible user IDs for a notification."""

    if notification_type not in NOTIFICATION_TEMPLATES:
        raise ValueError("Unknown notification type")

    if notification_type in ADMIN_NOTIFICATION_TYPES:
        rows = db.execute("""
            SELECT id
            FROM users
            WHERE role = 'admin'
              AND is_active = 1
            ORDER BY id
        """).fetchall()

    elif notification_type in ANALYST_NOTIFICATION_TYPES:
        rows = db.execute("""
            SELECT u.id
            FROM assessment_reports r
            JOIN investigation_cases c
                ON c.id = r.case_id
            JOIN users u
                ON u.id = c.user_id
            WHERE r.id = ?
              AND u.role = 'analyst'
              AND u.is_active = 1
        """, (report_id,)).fetchall()

    else:
        raise ValueError("Unsupported notification type")

    return [row["id"] for row in rows]


def queue_assessment_notification(
    db,
    report_id,
    revision_number,
    notification_type,
):
    """
    Create notification jobs for eligible recipients.

    The caller controls the database transaction.
    This function does not commit or send emails.
    """

    if notification_type not in NOTIFICATION_TEMPLATES:
        raise ValueError("Unknown notification type")

    version = db.execute("""
        SELECT decision
        FROM assessment_report_versions
        WHERE report_id = ?
          AND revision_number = ?
    """, (
        report_id,
        revision_number,
    )).fetchone()

    if version is None:
        raise ValueError("Assessment version not found")

    expected_decision = {
        "assessment_submitted": "pending",
        "assessment_resubmitted": "pending",
        "revision_requested": "needs_revision",
        "assessment_approved": "approved",
    }[notification_type]

    if version["decision"] != expected_decision:
        raise ValueError(
            "Notification does not match assessment decision"
        )

    if (
        notification_type == "assessment_submitted"
        and revision_number != 1
    ):
        raise ValueError(
            "Initial submission must be revision one"
        )

    if (
        notification_type == "assessment_resubmitted"
        and revision_number <= 1
    ):
        raise ValueError(
            "Resubmission requires a subsequent revision"
        )

    recipients = get_notification_recipients(
        db,
        report_id,
        notification_type,
    )

    queued = 0

    for recipient_id in recipients:
        cursor = db.execute("""
            INSERT INTO email_notifications (
                report_id,
                revision_number,
                recipient_id,
                notification_type
            )
            VALUES (?, ?, ?, ?)
            ON CONFLICT (
                report_id,
                revision_number,
                recipient_id,
                notification_type
            )
            DO NOTHING
        """, (
            report_id,
            revision_number,
            recipient_id,
            notification_type,
        ))

        queued += cursor.rowcount

    return queued
