"""Authenticated, client-scoped read-only persisted detection summaries.

No raw identities, HMAC tokens, AI payloads or MITRE IDs are returned.
"""
from fastapi import APIRouter, Depends
from auth.routes import get_current_user
from client_events import get_authorized_client
from detection_store import DB_FILE, counts, initialize, list_detections

router = APIRouter(prefix='/api/clients', tags=['Security Detections'])


@router.get('/{client_id}/detections')
def persisted_detections(client_id: int, user=Depends(get_current_user)):
    get_authorized_client(client_id, user)
    initialize(DB_FILE)
    return {
        'client_id': client_id,
        'source': 'persisted_splunk',
        'statistics': counts(client_id),
        'detections': list_detections(client_id),
    }
