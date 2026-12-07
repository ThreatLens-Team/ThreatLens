"""Read-only preview endpoint for the first detection milestone.

Does not send events to AI, change cases, or create notifications.
The current source returns only 100 recent Vet Clinic events; do not use this
preview endpoint as the final 100%-coverage ingestion pipeline.
"""
from fastapi import APIRouter, Depends
from auth.routes import get_current_user
from client_events import get_client_events
from detection_core import detect_patterns

router = APIRouter(prefix='/api/clients', tags=['Security Detections'])


@router.get('/{client_id}/detections/preview')
def preview_client_detections(client_id: int, user=Depends(get_current_user)):
    source_data = get_client_events(client_id=client_id, user=user)
    detections = detect_patterns(source_data['events'])
    # MITRE serves implementation logic/documentation, not our frontend UI.
    public_detections = [
        {key: value for key, value in detection.items() if not key.startswith('_')}
        for detection in detections
    ]
    return {
        'client_id': client_id,
        'source': source_data['source'],
        'coverage': 'preview_recent_events_only',
        'events_examined': source_data['count'],
        'detection_count': len(public_detections),
        'detections': public_detections,
    }
