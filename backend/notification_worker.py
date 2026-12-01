import logging

from contextlib import closing
from datetime import datetime, timedelta, timezone

from auth.database import get_connection
from email_notifications import (
    notifications_enabled,
    send_notification,
)
from notification_queue import (
    get_notification_recipients,
)


logger = logging.getLogger(__name__)

MAX_ATTEMPTS = 5
RETRY_DELAYS = (30, 120, 300, 900)
POLL_INTERVAL_SECONDS = 10


def database_timestamp(seconds=0):
    return (
        datetime.now(timezone.utc)
        + timedelta(seconds=seconds)
    ).strftime("%Y-%m-%d %H:%M:%S")


def claim_next_notification():
    """Atomically claim one eligible notification."""

    with closing(get_connection()) as db:
        db.execute("BEGIN IMMEDIATE")

        notification = db.execute("""
            SELECT *
            FROM email_notifications
            WHERE status IN ('pending', 'failed')
              AND attempts < ?
              AND next_retry_at <= CURRENT_TIMESTAMP
            ORDER BY next_retry_at, id
            LIMIT 1
        """, (MAX_ATTEMPTS,)).fetchone()

        if notification is None:
            db.commit()
            return None

        db.execute("""
            UPDATE email_notifications
            SET status = 'processing',
                attempts = attempts + 1,
                processing_started_at = CURRENT_TIMESTAMP,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
        """, (notification["id"],))

        claimed = db.execute("""
            SELECT *
            FROM email_notifications
            WHERE id = ?
        """, (notification["id"],)).fetchone()

        db.commit()

        return dict(claimed)


def get_eligible_recipient(notification):
    """Recheck recipient eligibility before delivery."""

    with closing(get_connection()) as db:

        recipients = get_notification_recipients(
            db,
            notification["report_id"],
            notification["notification_type"],
        )

        if notification["recipient_id"] not in recipients:
            return None

        user = db.execute("""
            SELECT email
            FROM users
            WHERE id = ?
              AND is_active = 1
        """, (
            notification["recipient_id"],
        )).fetchone()

        return user["email"] if user else None


def mark_sent(notification_id):
    with closing(get_connection()) as db:
        db.execute("""
            UPDATE email_notifications
            SET status = 'sent',
                sent_at = CURRENT_TIMESTAMP,
                updated_at = CURRENT_TIMESTAMP,
                processing_started_at = NULL,
                last_error = NULL
            WHERE id = ?
              AND status = 'processing'
        """, (notification_id,))

        db.commit()


def mark_skipped(notification_id):
    with closing(get_connection()) as db:
        db.execute("""
            UPDATE email_notifications
            SET status = 'skipped',
                updated_at = CURRENT_TIMESTAMP,
                processing_started_at = NULL,
                last_error = 'Recipient not eligible'
            WHERE id = ?
              AND status = 'processing'
        """, (notification_id,))

        db.commit()


def mark_failed(notification, error):
    attempts = notification["attempts"]

    # Store only the exception type.
    # Never store credentials or raw SMTP responses.
    safe_error = type(error).__name__

    if attempts < MAX_ATTEMPTS:
        delay = RETRY_DELAYS[attempts - 1]
        next_retry = database_timestamp(delay)
    else:
        next_retry = database_timestamp()

    with closing(get_connection()) as db:
        db.execute("""
            UPDATE email_notifications
            SET status = 'failed',
                updated_at = CURRENT_TIMESTAMP,
                next_retry_at = ?,
                processing_started_at = NULL,
                last_error = ?
            WHERE id = ?
              AND status = 'processing'
        """, (
            next_retry,
            safe_error,
            notification["id"],
        ))

        db.commit()

    logger.warning(
        "Notification %s failed on attempt %s: %s",
        notification["id"],
        attempts,
        safe_error,
    )


def return_to_queue(notification_id):
    """Return a claimed job if notifications are disabled."""

    with closing(get_connection()) as db:
        db.execute("""
            UPDATE email_notifications
            SET status = 'pending',
                attempts = MAX(attempts - 1, 0),
                updated_at = CURRENT_TIMESTAMP,
                processing_started_at = NULL
            WHERE id = ?
              AND status = 'processing'
        """, (notification_id,))

        db.commit()


def process_next_notification():
    """Process one queued notification."""

    if not notifications_enabled():
        return False

    notification = claim_next_notification()

    if notification is None:
        return False

    try:
        recipient = get_eligible_recipient(notification)

        if recipient is None:
            mark_skipped(notification["id"])
            return True

        result = send_notification(
            recipient,
            notification["notification_type"],
        )

    except Exception as error:
        mark_failed(notification, error)
        return True

    if result == "disabled":
        return_to_queue(notification["id"])
        return False

    if result != "sent":
        mark_failed(
            notification,
            RuntimeError("Unexpected delivery result"),
        )
        return True

    # Keep successful delivery recording separate from
    # SMTP failure handling to avoid automatic resending
    # if Gmail accepted the email but the database fails.
    mark_sent(notification["id"])

    return True


# Allow sufficient time for ordinary SMTP processing.
INTERRUPTED_AFTER_SECONDS = 300


def recover_interrupted_notifications():
    """
    Recover abandoned notification jobs.

    Delivery may already have occurred, so do not
    automatically resend notifications with an
    uncertain delivery result.
    """

    cutoff = database_timestamp(
        -INTERRUPTED_AFTER_SECONDS
    )

    with closing(get_connection()) as db:

        db.execute("BEGIN IMMEDIATE")

        cursor = db.execute("""
            UPDATE email_notifications
            SET status = 'failed',
                attempts = MAX(attempts, ?),
                processing_started_at = NULL,
                updated_at = CURRENT_TIMESTAMP,
                last_error = 'InterruptedDeliveryUncertain'
            WHERE status = 'processing'
              AND processing_started_at <= ?
        """, (
            MAX_ATTEMPTS,
            cutoff,
        ))

        recovered = cursor.rowcount

        db.commit()

    if recovered:
        logger.warning(
            "Recovered %s interrupted notification jobs "
            "with uncertain delivery status",
            recovered,
        )

    return recovered


def run_notification_worker(stop_event):
    """Process queued emails until shutdown is requested."""

    logger.info("ThreatLens notification worker started")

    try:
        while not stop_event.is_set():

            try:
                if notifications_enabled():

                    recover_interrupted_notifications()

                    # Process a limited batch per cycle.
                    for _ in range(20):

                        if stop_event.is_set():
                            break

                        if not process_next_notification():
                            break

            except Exception as error:

                # Avoid logging sensitive SMTP information.
                logger.error(
                    "Notification worker cycle failed: %s",
                    type(error).__name__,
                )

            # Wait without blocking a shutdown request.
            stop_event.wait(POLL_INTERVAL_SECONDS)

    finally:
        logger.info("ThreatLens notification worker stopped")
