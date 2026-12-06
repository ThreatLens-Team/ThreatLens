import json
import sqlite3
import time

from contextlib import closing

from fastapi import (
    APIRouter,
    HTTPException,
    Request,
    Response,
)

from starlette.concurrency import run_in_threadpool

from auth.database import get_connection
from auth.routes import check_request_origin
from auth.security import hash_password

from auth.invitation_security import (
    get_valid_invitation,
    InvalidInvitationError,
    database_timestamp,
    utc_now,
)


router = APIRouter(
    prefix="/api/auth/invitations",
    tags=["Analyst Account Activation"],
)


MIN_PASSWORD_LENGTH = 15
MAX_PASSWORD_LENGTH = 128

MAX_REQUEST_BYTES = 8192

RATE_WINDOW_SECONDS = 60

VALIDATION_LIMIT = 30
ACTIVATION_LIMIT = 10

GLOBAL_VALIDATION_LIMIT = 300
GLOBAL_ACTIVATION_LIMIT = 60


def invalid_invitation():
    return HTTPException(
        status_code=400,
        detail="Invalid or unavailable invitation.",
    )


def enforce_rate_limit(
    action,
    client_address,
    individual_limit,
    global_limit,
):
    now = int(time.time())

    window = now - (
        now % RATE_WINDOW_SECONDS
    )

    limits = [
        (
            f"{action}:global",
            global_limit,
        ),
        (
            f"{action}:client:{client_address}",
            individual_limit,
        ),
    ]

    with closing(get_connection()) as connection:
        with connection:
            connection.execute("BEGIN IMMEDIATE")

            # Retain rate-limit records briefly.
            connection.execute(
                """
                DELETE FROM invitation_rate_limits
                WHERE window_start < ?
                """,
                (window - 600,),
            )

            for scope, limit in limits:
                row = connection.execute(
                    """
                    SELECT attempts
                    FROM invitation_rate_limits
                    WHERE scope = ?
                      AND window_start = ?
                    """,
                    (scope, window),
                ).fetchone()

                if row and row["attempts"] >= limit:
                    raise HTTPException(
                        status_code=429,
                        detail=(
                            "Too many requests. "
                            "Please try again later."
                        ),
                        headers={
                            "Retry-After": str(
                                RATE_WINDOW_SECONDS
                                - (now - window)
                            )
                        },
                    )

            for scope, limit in limits:
                connection.execute(
                    """
                    INSERT INTO invitation_rate_limits (
                        scope,
                        window_start,
                        attempts
                    )
                    VALUES (?, ?, 1)

                    ON CONFLICT(scope, window_start)
                    DO UPDATE SET
                        attempts = attempts + 1
                    """,
                    (scope, window),
                )


async def read_request_payload(
    request,
    allowed_fields,
):
    # Parse manually so validation errors do not
    # echo invitation tokens or passwords.

    content_type = (
        request.headers.get("content-type", "")
        .split(";", 1)[0]
        .strip()
        .lower()
    )

    if content_type != "application/json":
        raise HTTPException(
            status_code=415,
            detail="JSON request required.",
        )

    body = bytearray()

    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_REQUEST_BYTES:
            raise HTTPException(
                status_code=413,
                detail="Request is too large.",
            )

        body.extend(chunk)

    try:
        payload = json.loads(body)

    except (ValueError, UnicodeError, RecursionError):
        raise HTTPException(
            status_code=400,
            detail="Invalid request.",
        ) from None

    if (
        not isinstance(payload, dict)
        or set(payload) != set(allowed_fields)
    ):
        raise HTTPException(
            status_code=400,
            detail="Invalid request fields.",
        )

    return payload


def get_client_address(request):
    # Use the address provided by the server.
    # Do not directly trust user-supplied forwarding headers.
    if request.client:
        return request.client.host

    return "unknown"


def find_invitation(connection, token):
    try:
        return get_valid_invitation(
            connection,
            token,
        )

    except InvalidInvitationError:
        raise invalid_invitation() from None


def ensure_email_available(connection, email):
    existing = connection.execute(
        """
        SELECT id
        FROM users
        WHERE email = ? COLLATE NOCASE
        """,
        (email,),
    ).fetchone()

    if existing:
        raise invalid_invitation()


def validate_invitation_credentials(token):
    with closing(get_connection()) as connection:

        invitation = find_invitation(
            connection,
            token,
        )

        ensure_email_available(
            connection,
            invitation["email"],
        )

    # Never expose raw tokens or token hashes.
    return {
        "email": invitation["email"],
        "role": "analyst",
        "expires_at": invitation["expires_at"],
    }


def validate_password(password, confirmation):
    if (
        not isinstance(password, str)
        or not isinstance(confirmation, str)
    ):
        raise HTTPException(
            status_code=400,
            detail="Invalid password.",
        )

    if not (
        MIN_PASSWORD_LENGTH
        <= len(password)
        <= MAX_PASSWORD_LENGTH
    ):
        raise HTTPException(
            status_code=400,
            detail=(
                "Password must contain "
                "15 to 128 characters."
            ),
        )

    if password != confirmation:
        raise HTTPException(
            status_code=400,
            detail="Passwords do not match.",
        )

    try:
        password.encode("utf-8")

    except UnicodeError:
        raise HTTPException(
            status_code=400,
            detail="Invalid password characters.",
        ) from None


def activate_analyst(
    token,
    password,
    confirmation,
):
    validate_password(
        password,
        confirmation,
    )

    # Check invitation validity before performing
    # expensive Argon2id password hashing.
    with closing(get_connection()) as connection:
        invitation = find_invitation(
            connection,
            token,
        )

        ensure_email_available(
            connection,
            invitation["email"],
        )

    # Do not hold a database write lock while hashing.
    password_hash = hash_password(password)

    try:
        with closing(get_connection()) as connection:
            with connection:
                connection.execute("BEGIN IMMEDIATE")

                # Revalidate after hashing to prevent
                # concurrent redemption or revocation.
                invitation = find_invitation(
                    connection,
                    token,
                )

                email = invitation["email"]

                ensure_email_available(
                    connection,
                    email,
                )

                # Email and role come exclusively from
                # trusted backend invitation information.
                cursor = connection.execute(
                    """
                    INSERT INTO users (
                        email,
                        password_hash,
                        role,
                        is_active
                    )
                    VALUES (?, ?, 'analyst', 1)
                    """,
                    (
                        email,
                        password_hash,
                    ),
                )

                user_id = cursor.lastrowid

                now = database_timestamp(
                    utc_now()
                )

                consumed = connection.execute(
                    """
                    UPDATE analyst_invitations
                    SET
                        used_at = ?,
                        activated_user_id = ?
                    WHERE id = ?
                      AND used_at IS NULL
                      AND revoked_at IS NULL
                      AND expires_at > ?
                    """,
                    (
                        now,
                        user_id,
                        invitation["id"],
                        now,
                    ),
                )

                if consumed.rowcount != 1:
                    # Raising an exception rolls back
                    # both account creation and token use.
                    raise invalid_invitation()

    except sqlite3.IntegrityError:
        raise invalid_invitation() from None

    return {
        "message": (
            "Account activated successfully. "
            "You can now sign in to ThreatLens."
        ),
        "email": email,
        "role": "analyst",
    }


@router.post("/validate")
async def validate_invitation(
    request: Request,
    response: Response,
):
    check_request_origin(request)

    await run_in_threadpool(
        enforce_rate_limit,
        "validate",
        get_client_address(request),
        VALIDATION_LIMIT,
        GLOBAL_VALIDATION_LIMIT,
    )

    payload = await read_request_payload(
        request,
        {"token"},
    )

    result = await run_in_threadpool(
        validate_invitation_credentials,
        payload["token"],
    )

    response.headers["Cache-Control"] = "no-store"

    return result


@router.post("/activate", status_code=201)
async def activate_invitation(
    request: Request,
    response: Response,
):
    check_request_origin(request)

    await run_in_threadpool(
        enforce_rate_limit,
        "activate",
        get_client_address(request),
        ACTIVATION_LIMIT,
        GLOBAL_ACTIVATION_LIMIT,
    )

    payload = await read_request_payload(
        request,
        {
            "token",
            "password",
            "confirm_password",
        },
    )

    result = await run_in_threadpool(
        activate_analyst,
        payload["token"],
        payload["password"],
        payload["confirm_password"],
    )

    response.headers["Cache-Control"] = "no-store"

    return result
