import os
import ssl
import smtplib
import certifi

from pathlib import Path
from email.message import EmailMessage
from email.utils import formataddr
from urllib.parse import urlsplit

from dotenv import load_dotenv
from email_validator import validate_email


# Load private email configuration.
load_dotenv(Path(__file__).resolve().parent / ".env")


# Fixed notification templates.
NOTIFICATION_TEMPLATES = {
    "assessment_submitted": {
        "subject": "ThreatLens - Assessment Ready for Review",
        "message": (
            "A new security assessment has been submitted "
            "and is ready for your review."
        ),
        "action": (
            "Please sign in to ThreatLens to review the assessment."
        ),
    },
    "revision_requested": {
        "subject": "ThreatLens - Assessment Requires Revision",
        "message": (
            "An administrator has reviewed your assessment "
            "and requested revisions."
        ),
        "action": (
            "Please sign in to ThreatLens to view the feedback "
            "and make the necessary changes."
        ),
    },
    "assessment_resubmitted": {
        "subject": "ThreatLens - Revised Assessment Ready for Review",
        "message": (
            "A revised security assessment has been submitted "
            "and is ready for your review."
        ),
        "action": (
            "Please sign in to ThreatLens to review "
            "the revised assessment."
        ),
    },
    "assessment_approved": {
        "subject": "ThreatLens - Assessment Approved",
        "message": (
            "Your security assessment has been reviewed "
            "and approved by an administrator."
        ),
        "action": (
            "You can sign in to ThreatLens to view "
            "your approved assessment."
        ),
    },
}


def notifications_enabled():
    return (
        os.getenv("EMAIL_NOTIFICATIONS_ENABLED", "false")
        .strip()
        .lower()
        == "true"
    )


def get_application_url():
    url = os.getenv("THREATLENS_APP_URL", "").strip()

    if not url or any(
        char.isspace() or ord(char) < 32 for char in url
    ):
        return None

    try:
        parsed = urlsplit(url)

        if (
            not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or "\\" in url
        ):
            return None

        # Validate port if one is provided.
        _ = parsed.port

        if parsed.scheme == "https":
            return url

        # Permit HTTP only for local development.
        if (
            parsed.scheme == "http"
            and parsed.hostname in ("localhost", "127.0.0.1")
        ):
            return url

    except ValueError:
        return None

    return None


def build_notification(recipient, notification_type):
    recipient = validate_email(
        recipient,
        check_deliverability=False,
    ).normalized

    if notification_type not in NOTIFICATION_TEMPLATES:
        raise ValueError("Unknown notification type")

    template = NOTIFICATION_TEMPLATES[notification_type]

    message = EmailMessage()

    message["Subject"] = template["subject"]
    message["From"] = formataddr((
        os.getenv("SMTP_FROM_NAME", "ThreatLens Notifications"),
        os.environ["SMTP_FROM_EMAIL"],
    ))
    message["To"] = recipient

    body = [
        "Hello,",
        template["message"],
        template["action"],
    ]

    application_url = get_application_url()

    if application_url:
        body.append(f"Sign in: {application_url}")

    body.extend([
        "Thank you,\nThreatLens Notifications",
        (
            "This is an automated notification. "
            "Assessment details are only available within ThreatLens."
        ),
    ])

    message.set_content("\n\n".join(body))

    return message


def send_notification(recipient, notification_type):
    if not notifications_enabled():
        return "disabled"

    message = build_notification(
        recipient,
        notification_type,
    )

    return send_email_message(message)


def send_email_message(message):
    """Deliver a prepared email using the existing SMTP configuration."""

    ssl_context = ssl.create_default_context(
        cafile=certifi.where()
    )

    with smtplib.SMTP(
        os.getenv("SMTP_HOST", "smtp.gmail.com"),
        int(os.getenv("SMTP_PORT", "587")),
        timeout=int(os.getenv("SMTP_TIMEOUT", "15")),
    ) as server:

        server.ehlo()
        server.starttls(context=ssl_context)
        server.ehlo()

        server.login(
            os.environ["SMTP_USERNAME"],
            os.environ["SMTP_PASSWORD"],
        )

        server.send_message(message)

    return "sent"
