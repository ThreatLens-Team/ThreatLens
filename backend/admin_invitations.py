import sqlite3

from contextlib import closing
from datetime import timedelta

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Request,
)

from pydantic import BaseModel, Field

from email_validator import (
    validate_email,
    EmailNotValidError,
)

from auth.database import get_connection
from auth.routes import check_request_origin

from admin_users import require_admin

from auth.invitation_security import (
    create_invitation_credentials,
    database_timestamp,
    utc_now,
)

from invitation_emails import send_invitation_email

from email_notifications import (
    notifications_enabled,
    get_application_url,
)


router = APIRouter(
    prefix="/api/admin/invitations",
    tags=["Admin Analyst Invitations"],
)


MAX_INVITATIONS_PER_HOUR = 10


class InvitationCreate(BaseModel):
    email: str = Field(
        min_length=3,
        max_length=254,
    )


def normalize_email(email):
    try:
        return validate_email(
            email.strip(),
            check_deliverability=False,
        ).normalized.lower()

    except EmailNotValidError:
        raise HTTPException(
            status_code=400,
            detail="Please enter a valid email address.",
        ) from None


def format_invitation(row):
    invitation = dict(row)

    # Explicitly allow only safe response fields.
    allowed_fields = (
        "id",
        "email",
        "invited_by",
        "created_at",
        "expires_at",
        "used_at",
        "revoked_at",
        "activated_user_id",
        "delivery_status",
        "sent_at",
    )

    result = {
        key: invitation[key]
        for key in allowed_fields
    }

    if invitation["used_at"]:
        result["status"] = "accepted"

    elif invitation["delivery_status"] == "failed":
        result["status"] = "delivery_failed"

    elif invitation["revoked_at"]:
        result["status"] = "revoked"

    elif invitation["expires_at"] <= database_timestamp(
        utc_now()
    ):
        result["status"] = "expired"

    else:
        result["status"] = "pending"

    return result


def ensure_email_available(email):
    if (
        not notifications_enabled()
        or not get_application_url()
    ):
        raise HTTPException(
            status_code=503,
            detail="Invitation email delivery is unavailable.",
        )


def ensure_account_does_not_exist(connection, email):
    existing = connection.execute(
        """
        SELECT id
        FROM users
        WHERE email = ? COLLATE NOCASE
        """,
        (email,),
    ).fetchone()

    if existing:
        raise HTTPException(
            status_code=409,
            detail="An account with this email already exists.",
        )


def enforce_issuance_limit(connection, admin_id):
    cutoff = database_timestamp(
        utc_now() - timedelta(hours=1)
    )

    total = connection.execute(
        """
        SELECT COUNT(*) AS total
        FROM analyst_invitations
        WHERE invited_by = ?
          AND created_at > ?
        """,
        (admin_id, cutoff),
    ).fetchone()["total"]

    if total >= MAX_INVITATIONS_PER_HOUR:
        raise HTTPException(
            status_code=429,
            detail=(
                "Invitation limit reached. "
                "Please try again later."
            ),
        )


def insert_invitation(connection, email, admin_id):
    credentials = create_invitation_credentials()

    cursor = connection.execute(
        """
        INSERT INTO analyst_invitations (
            email,
            token_hash,
            invited_by,
            expires_at
        )
        VALUES (?, ?, ?, ?)
        """,
        (
            email,
            credentials["token_hash"],
            admin_id,
            credentials["expires_at"],
        ),
    )

    return cursor.lastrowid, credentials["token"]


def deliver_invitation(invitation_id, email, token):
    try:
        delivery = send_invitation_email(email, token)

        if delivery != "sent":
            raise RuntimeError(
                "Invitation delivery unsuccessful."
            )

    except Exception:
        # Never expose raw tokens or SMTP exception details.
        with closing(get_connection()) as connection:
            with connection:
                connection.execute("BEGIN IMMEDIATE")

                connection.execute(
                    """
                    UPDATE analyst_invitations
                    SET
                        delivery_status = 'failed',
                        revoked_at = COALESCE(
                            revoked_at,
                            CURRENT_TIMESTAMP
                        )
                    WHERE id = ?
                      AND used_at IS NULL
                    """,
                    (invitation_id,),
                )

        raise HTTPException(
            status_code=502,
            detail=(
                "Unable to confirm invitation email delivery. "
                "Refresh invitations before retrying."
            ),
        ) from None

    with closing(get_connection()) as connection:
        with connection:
            connection.execute(
                """
                UPDATE analyst_invitations
                SET
                    delivery_status = 'sent',
                    sent_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (invitation_id,),
            )

            invitation = connection.execute(
                """
                SELECT *
                FROM analyst_invitations
                WHERE id = ?
                """,
                (invitation_id,),
            ).fetchone()

    return {
        "message": "Invitation email sent.",
        "invitation": format_invitation(invitation),
    }


# List all invitation records.
@router.get("")
def list_invitations(admin=Depends(require_admin)):
    with closing(get_connection()) as connection:
        rows = connection.execute(
            """
            SELECT *
            FROM analyst_invitations
            ORDER BY created_at DESC, id DESC
            """
        ).fetchall()

    return {
        "invitations": [
            format_invitation(row)
            for row in rows
        ],
    }


# Create a new analyst invitation.
@router.post("", status_code=201)
def create_invitation(
    payload: InvitationCreate,
    request: Request,
    admin=Depends(require_admin),
):
    check_request_origin(request)

    email = normalize_email(payload.email)

    ensure_email_available(email)

    try:
        with closing(get_connection()) as connection:
            with connection:
                connection.execute("BEGIN IMMEDIATE")

                ensure_account_does_not_exist(
                    connection,
                    email,
                )

                enforce_issuance_limit(
                    connection,
                    admin["id"],
                )

                # Retire expired outstanding invitations
                # before issuing a new one.
                connection.execute(
                    """
                    UPDATE analyst_invitations
                    SET revoked_at = CURRENT_TIMESTAMP
                    WHERE email = ?
                      AND expires_at <= ?
                      AND used_at IS NULL
                      AND revoked_at IS NULL
                    """,
                    (
                        email,
                        database_timestamp(utc_now()),
                    ),
                )

                invitation_id, token = insert_invitation(
                    connection,
                    email,
                    admin["id"],
                )

    except sqlite3.IntegrityError:
        raise HTTPException(
            status_code=409,
            detail=(
                "Unable to create invitation. "
                "An outstanding invitation may already exist."
            ),
        ) from None

    # SMTP runs outside the database transaction.
    return deliver_invitation(
        invitation_id,
        email,
        token,
    )


# Replace and resend an invitation.
@router.post("/{invitation_id}/resend")
def resend_invitation(
    invitation_id: int,
    request: Request,
    admin=Depends(require_admin),
):
    check_request_origin(request)

    try:
        with closing(get_connection()) as connection:
            with connection:
                connection.execute("BEGIN IMMEDIATE")

                invitation = connection.execute(
                    """
                    SELECT *
                    FROM analyst_invitations
                    WHERE id = ?
                    """,
                    (invitation_id,),
                ).fetchone()

                if invitation is None:
                    raise HTTPException(
                        status_code=404,
                        detail="Invitation not found.",
                    )

                if invitation["used_at"]:
                    raise HTTPException(
                        status_code=409,
                        detail=(
                            "An accepted invitation "
                            "cannot be resent."
                        ),
                    )

                email = invitation["email"]

                ensure_email_available(email)

                ensure_account_does_not_exist(
                    connection,
                    email,
                )

                enforce_issuance_limit(
                    connection,
                    admin["id"],
                )

                # Invalidate the previous token and create
                # a replacement in the same transaction.
                connection.execute(
                    """
                    UPDATE analyst_invitations
                    SET revoked_at = COALESCE(
                        revoked_at,
                        CURRENT_TIMESTAMP
                    )
                    WHERE id = ?
                      AND used_at IS NULL
                    """,
                    (invitation_id,),
                )

                new_id, token = insert_invitation(
                    connection,
                    email,
                    admin["id"],
                )

    except sqlite3.IntegrityError:
        raise HTTPException(
            status_code=409,
            detail=(
                "Unable to resend invitation. "
                "Another outstanding invitation may exist."
            ),
        ) from None

    return deliver_invitation(
        new_id,
        email,
        token,
    )


# Revoke an unused invitation.
@router.delete("/{invitation_id}")
def revoke_invitation(
    invitation_id: int,
    request: Request,
    admin=Depends(require_admin),
):
    check_request_origin(request)

    with closing(get_connection()) as connection:
        with connection:
            connection.execute("BEGIN IMMEDIATE")

            invitation = connection.execute(
                """
                SELECT *
                FROM analyst_invitations
                WHERE id = ?
                """,
                (invitation_id,),
            ).fetchone()

            if invitation is None:
                raise HTTPException(
                    status_code=404,
                    detail="Invitation not found.",
                )

            if invitation["used_at"]:
                raise HTTPException(
                    status_code=409,
                    detail=(
                        "An accepted invitation "
                        "cannot be revoked."
                    ),
                )

            connection.execute(
                """
                UPDATE analyst_invitations
                SET revoked_at = COALESCE(
                    revoked_at,
                    CURRENT_TIMESTAMP
                )
                WHERE id = ?
                """,
                (invitation_id,),
            )

            updated = connection.execute(
                """
                SELECT *
                FROM analyst_invitations
                WHERE id = ?
                """,
                (invitation_id,),
            ).fetchone()

    return {
        "message": "Invitation revoked successfully.",
        "invitation": format_invitation(updated),
    }
