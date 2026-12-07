import hashlib
import re
import secrets

from datetime import datetime, timedelta, timezone


# Invitation security configuration.
INVITATION_TOKEN_BYTES = 32
INVITATION_EXPIRATION_HOURS = 24

TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}")


class InvalidInvitationError(Exception):
    """Raised when an invitation cannot be used."""


def utc_now():
    return datetime.now(timezone.utc)


def database_timestamp(value):
    # Match SQLite CURRENT_TIMESTAMP format using UTC.
    return value.astimezone(timezone.utc).strftime(
        "%Y-%m-%d %H:%M:%S"
    )


def generate_invitation_token():
    # 32 random bytes provide 256 bits of entropy.
    return secrets.token_urlsafe(
        INVITATION_TOKEN_BYTES
    )


def hash_invitation_token(token):
    if (
        not isinstance(token, str)
        or TOKEN_PATTERN.fullmatch(token) is None
    ):
        raise InvalidInvitationError(
            "Invalid or unavailable invitation."
        )

    return hashlib.sha256(
        token.encode("ascii")
    ).hexdigest()


def get_invitation_expiration():
    return database_timestamp(
        utc_now() + timedelta(
            hours=INVITATION_EXPIRATION_HOURS
        )
    )


def create_invitation_credentials():
    token = generate_invitation_token()

    return {
        "token": token,
        "token_hash": hash_invitation_token(token),
        "expires_at": get_invitation_expiration(),
    }


def get_valid_invitation(connection, token):
    token_hash = hash_invitation_token(token)

    invitation = connection.execute(
        """
        SELECT
            id,
            email,
            invited_by,
            created_at,
            expires_at,
            used_at,
            revoked_at,
            activated_user_id
        FROM analyst_invitations
        WHERE token_hash = ?
          AND used_at IS NULL
          AND revoked_at IS NULL
          AND activated_user_id IS NULL
          AND expires_at > ?
        """,
        (
            token_hash,
            database_timestamp(utc_now()),
        ),
    ).fetchone()

    if invitation is None:
        raise InvalidInvitationError(
            "Invalid or unavailable invitation."
        )

    return dict(invitation)
