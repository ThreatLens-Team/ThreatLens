
"""Derive trusted authentication context from authorized IAM events."""

from collections.abc import Mapping
from datetime import datetime, timezone


def parse_event_time(value):
    """Parse timezone-aware ISO event timestamps."""
    if not isinstance(value, str):
        return None

    try:
        parsed = datetime.fromisoformat(
            value.strip().replace("Z", "+00:00")
        )
    except ValueError:
        return None

    if parsed.tzinfo is None:
        return None

    return parsed.astimezone(timezone.utc)


def derive_authentication_context(selected_event, events):
    """
    Find observed login failures for the selected username
    during the preceding five minutes.

    Events must originate from the authorized client source.
    Returns no indicators when evidence is insufficient.
    """
    if not isinstance(selected_event, Mapping):
        return {}

    if not isinstance(events, (list, tuple)):
        return {}

    event_type = selected_event.get("event_type")

    if event_type not in ("LOGIN_SUCCESS", "LOGIN_FAILURE"):
        return {}

    username = selected_event.get("username")

    if not isinstance(username, str):
        return {}

    username = username.strip().casefold()

    if username in ("", "unknown", "not available", "null"):
        return {}

    selected_time = parse_event_time(
        selected_event.get("timestamp")
    )

    if selected_time is None:
        return {}

    failure_count = 0
    seen_ids = set()

    for item in events:
        if not isinstance(item, Mapping):
            continue

        if item.get("event_type") != "LOGIN_FAILURE":
            continue

        candidate_user = item.get("username")

        if not isinstance(candidate_user, str):
            continue

        if candidate_user.strip().casefold() != username:
            continue

        event_id = item.get("id")

        if not isinstance(event_id, str) or not event_id:
            continue

        if event_id in seen_ids:
            continue

        event_time = parse_event_time(
            item.get("timestamp")
        )

        if event_time is None:
            continue

        seconds_before = (
            selected_time - event_time
        ).total_seconds()

        if 0 <= seconds_before <= 300:
            failure_count += 1
            seen_ids.add(event_id)

    if failure_count == 0:
        return {}

    context = {
        "failed_attempts_5m": failure_count,
    }

    if event_type == "LOGIN_SUCCESS":
        context["successful_login_after_failures"] = True

    return context
