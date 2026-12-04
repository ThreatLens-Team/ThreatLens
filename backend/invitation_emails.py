from email.message import EmailMessage
from email.utils import formataddr
from urllib.parse import urlencode
import os

from email_validator import validate_email

from auth.invitation_security import (
    hash_invitation_token,
    INVITATION_EXPIRATION_HOURS,
)

from email_notifications import (
    notifications_enabled,
    get_application_url,
    send_email_message,
)


class InvitationEmailError(Exception):
    """Raised when invitation email delivery is unavailable."""


def build_activation_url(token):
    # Validate the token format without exposing it.
    hash_invitation_token(token)

    application_url = get_application_url()

    if not application_url:
        raise InvitationEmailError(
            "Invitation application URL is not configured."
        )

    # Use a URL fragment so the token is not included
    # in normal frontend HTTP request URLs.
    fragment = urlencode({"token": token})

    return (
        application_url.rstrip("/")
        + "/activate-account#"
        + fragment
    )


def build_invitation_email(recipient, token):
    recipient = validate_email(
        recipient,
        check_deliverability=False,
    ).normalized

    activation_url = build_activation_url(token)

    message = EmailMessage()

    message["Subject"] = (
        "ThreatLens - You've Been Invited"
    )

    message["From"] = formataddr((
        os.getenv(
            "SMTP_FROM_NAME",
            "ThreatLens Notifications",
        ),
        os.environ["SMTP_FROM_EMAIL"],
    ))

    message["To"] = recipient

    body = [
        "Hello,",

        (
            "A ThreatLens administrator has invited you "
            "to join the platform as a Security Analyst."
        ),

        (
            "To activate your account, open the secure "
            "invitation link below and create your password."
        ),

        activation_url,

        (
            f"This invitation expires after "
            f"{INVITATION_EXPIRATION_HOURS} hours "
            "and can only be used once."
        ),

        (
            "Your password is private. "
            "Do not share your password or activation link."
        ),

        (
            "If you were not expecting this invitation, "
            "you can safely ignore this email."
        ),

        'Thank you,\nThreatLens Notifications',

        "This is an automated invitation from ThreatLens.",
    ]

    message.set_content('\n\n'.join(body))

    return message


def send_invitation_email(recipient, token):
    if not notifications_enabled():
        raise InvitationEmailError(
            "Invitation email delivery is disabled."
        )

    message = build_invitation_email(
        recipient,
        token,
    )

    try:
        return send_email_message(message)

    except Exception:
        # Do not return SMTP errors or invitation credentials
        # to the frontend.
        raise InvitationEmailError(
            "Unable to deliver invitation email."
        ) from None
