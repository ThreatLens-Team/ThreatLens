from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from auth.database import initialize_database
from auth.routes import router as auth_router
from clients import router as clients_router
from client_events import router as client_events_router
from client_investigations import router as client_investigations_router
from client_cases import router as client_cases_router
from assessment_reports import router as assessment_reports_router

from admin_users import router as admin_users_router
from admin_assessments import router as admin_assessments_router

@asynccontextmanager
async def lifespan(app: FastAPI):
    initialize_database()
    yield


app = FastAPI(lifespan=lifespan)


app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH"],
    allow_headers=["Content-Type"],
)


# Authentication endpoints.
app.include_router(auth_router)

# Client management endpoints.
app.include_router(clients_router)

# Administrator user management endpoints.
app.include_router(admin_users_router)

app.include_router(admin_assessments_router)

# Authorized client-specific security events.
app.include_router(client_events_router)
app.include_router(client_investigations_router)

app.include_router(client_cases_router)
app.include_router(assessment_reports_router)

@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "service": "ThreatLens API",
    }
