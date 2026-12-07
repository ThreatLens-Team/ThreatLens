import sqlite3

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from auth.database import get_connection
from auth.routes import get_current_user, check_request_origin


router = APIRouter(prefix="/api/clients", tags=["Clients"])


class ClientCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)


class AnalystAssignment(BaseModel):
    user_id: int = Field(gt=0)
    client_id: int = Field(gt=0)


def require_admin(user=Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator access required",
        )

    return user


# List the clients the current user may access.
@router.get("")
def list_clients(user=Depends(get_current_user)):
    with get_connection() as connection:
        if user["role"] == "admin":
            rows = connection.execute("""
                SELECT id, name, is_active
                FROM clients
                WHERE is_active = 1
                ORDER BY name
            """).fetchall()
        else:
            rows = connection.execute("""
                SELECT c.id, c.name, c.is_active
                FROM clients AS c
                JOIN analyst_client_assignments AS a
                    ON a.client_id = c.id
                WHERE a.user_id = ?
                  AND c.is_active = 1
                ORDER BY c.name
            """, (user["id"],)).fetchall()

    return {"clients": [dict(row) for row in rows]}


# Only administrators can register clients.
@router.post("", status_code=201)
def create_client(
    client: ClientCreate,
    admin=Depends(require_admin),
):
    name = client.name.strip()

    if not name:
        raise HTTPException(
            status_code=422,
            detail="Client name cannot be empty",
        )

    try:
        with get_connection() as connection:
            cursor = connection.execute("""
                INSERT INTO clients (name)
                VALUES (?)
            """, (name,))
            client_id = cursor.lastrowid
            connection.commit()

    except sqlite3.IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="Client already exists",
        )

    return {
        "id": client_id,
        "name": name,
        "is_active": 1,
    }


# Administrators can view all analyst assignments.
@router.get("/assignments")
def list_assignments(admin=Depends(require_admin)):
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT
                a.user_id,
                u.email AS analyst_email,
                a.client_id,
                c.name AS client_name,
                a.assigned_at
            FROM analyst_client_assignments AS a
            JOIN users AS u ON u.id = a.user_id
            JOIN clients AS c ON c.id = a.client_id
            ORDER BY u.email, c.name
        """).fetchall()

    return {"assignments": [dict(row) for row in rows]}


# Administrators can assign analysts to clients.
@router.post("/assignments", status_code=201)
def assign_analyst(
    assignment: AnalystAssignment,
    admin=Depends(require_admin),
):
    with get_connection() as connection:
        analyst = connection.execute("""
            SELECT id, role, is_active
            FROM users
            WHERE id = ?
        """, (assignment.user_id,)).fetchone()

        if (
            analyst is None
            or analyst["role"] != "analyst"
            or analyst["is_active"] != 1
        ):
            raise HTTPException(
                status_code=400,
                detail="Valid active analyst required",
            )

        client = connection.execute("""
            SELECT id, is_active
            FROM clients
            WHERE id = ?
        """, (assignment.client_id,)).fetchone()

        if client is None or client["is_active"] != 1:
            raise HTTPException(
                status_code=400,
                detail="Valid active client required",
            )

        try:
            connection.execute("""
                INSERT INTO analyst_client_assignments
                    (user_id, client_id)
                VALUES (?, ?)
            """, (
                assignment.user_id,
                assignment.client_id,
            ))
            connection.commit()

        except sqlite3.IntegrityError:
            raise HTTPException(
                status_code=409,
                detail="Analyst is already assigned to this client",
            )

    return {
        "message": "Analyst assigned successfully",
        "user_id": assignment.user_id,
        "client_id": assignment.client_id,
    }


# Administrators can retrieve active analyst accounts
# for client assignment management.
@router.get("/analysts")
def list_analysts(admin=Depends(require_admin)):
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT id, email, is_active
            FROM users
            WHERE role = 'analyst'
              AND is_active = 1
            ORDER BY email
        """).fetchall()

    return {
        "analysts": [dict(row) for row in rows]
    }


# Administrators can revoke individual client assignments.
@router.delete("/assignments/{user_id}/{client_id}")
def remove_analyst_assignment(
    user_id: int,
    client_id: int,
    request: Request,
    admin=Depends(require_admin),
):
    check_request_origin(request)

    with get_connection() as connection:
        # Serialize validation and removal in one transaction.
        connection.execute("BEGIN IMMEDIATE")

        assignment = connection.execute(
            """
            SELECT 1
            FROM analyst_client_assignments
            WHERE user_id = ?
              AND client_id = ?
            """,
            (user_id, client_id),
        ).fetchone()

        if assignment is None:
            raise HTTPException(
                status_code=404,
                detail="Analyst assignment not found",
            )

        # At least one OTHER active analyst must remain.
        remaining = connection.execute(
            """
            SELECT COUNT(*) AS total
            FROM analyst_client_assignments a
            JOIN users u ON u.id = a.user_id
            WHERE a.client_id = ?
              AND a.user_id != ?
              AND u.role = 'analyst'
              AND u.is_active = 1
            """,
            (client_id, user_id),
        ).fetchone()["total"]

        if remaining == 0:
            raise HTTPException(
                status_code=409,
                detail=(
                    "Cannot remove this analyst because no other "
                    "active analyst is assigned to this client. "
                    "Assign another active analyst first."
                ),
            )

        # Prevent unfinished investigations from becoming orphaned.
        unfinished = connection.execute(
            """
            SELECT COUNT(DISTINCT c.id) AS total
            FROM investigation_cases c
            LEFT JOIN assessment_reports r
                ON r.case_id = c.id
            WHERE c.user_id = ?
              AND c.client_id = ?
              AND (
                  c.status IS NULL
                  OR c.status != 'verified'
                  OR (
                      r.id IS NOT NULL
                      AND (
                          r.status IS NULL
                          OR r.status != 'approved'
                      )
                  )
              )
            """,
            (user_id, client_id),
        ).fetchone()["total"]

        if unfinished > 0:
            raise HTTPException(
                status_code=409,
                detail=(
                    f"Cannot remove this analyst because they own "
                    f"{unfinished} unfinished investigation(s) "
                    f"for this client. Complete the investigations "
                    f"before removing access."
                ),
            )

        # Remove only the client assignment.
        cursor = connection.execute(
            """
            DELETE FROM analyst_client_assignments
            WHERE user_id = ?
              AND client_id = ?
            """,
            (user_id, client_id),
        )

        if cursor.rowcount != 1:
            raise HTTPException(
                status_code=409,
                detail="Unable to remove analyst assignment",
            )

        connection.commit()

    return {
        "message": "Analyst access removed successfully",
        "user_id": user_id,
        "client_id": client_id,
    }
