"""Phase 1: deterministic IAM pattern detection and privacy-safe AI context.

This module never sends information over the network. It operates on normalized
ThreatLens client events and does not change existing investigation/assessment code.
MITRE ATT&CK IDs are maintained as private development metadata, not UI fields.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from ipaddress import ip_address
from typing import Any

WINDOW_5M = 5 * 60
WINDOW_10M = 10 * 60
WINDOW_24H = 24 * 60 * 60

# Raw event names are allowlisted before they may enter an external AI context.
ALLOWED_TYPES = frozenset('''
LOGIN_SUCCESS LOGIN_FAILURE LOGOUT PASSWORD_CHANGE PASSWORD_RESET ACCOUNT_LOCKED
LOGIN_BLOCKED PASSWORD_RESET_REQUESTED ACCOUNT_CREATED ACCOUNT_DEACTIVATED
ACCOUNT_REACTIVATED ACCOUNT_DELETED ACCOUNT_UPDATED ACCOUNT_LOCKED_BY_ADMIN
ACCOUNT_UNLOCKED ACCOUNT_RECOVERY UNAUTHORIZED_ACCESS ROLE_CHANGE
PERMISSION_GRANTED PERMISSION_REVOKED PRIVILEGED_ACCESS PRIVILEGE_ESCALATION
ACCESS_POLICY_CHANGED ACCESS_DENIED MFA_SUCCESS MFA_FAILURE MFA_ENABLED
MFA_DISABLED MFA_METHOD_CHANGED MFA_RECOVERY_USED SESSION_CREATED
SESSION_EXPIRED SESSION_REVOKED SESSION_TIMEOUT CONCURRENT_SESSION_DETECTED
SSO_LOGIN_SUCCESS SSO_LOGIN_FAILURE TOKEN_VALIDATION_FAILURE
IDENTITY_PROVIDER_CHANGED FEDERATION_CONFIGURATION_CHANGED

RATE_LIMIT_EXCEEDED
'''.split())
ALLOWED_RESULTS = frozenset(('SUCCESS', 'FAILURE', 'DENIED', 'BLOCKED', 'UNKNOWN'))


def _epoch(event: dict[str, Any]) -> float | None:
    """Use epoch if available; otherwise parse formatted event timestamps.

    Named display timezones are handled explicitly, not silently assumed UTC.
    """
    for key in ('event_epoch', 'timestamp_epoch', '_time'):
        value = event.get(key)
        if value is not None and value != '':
            try:
                result = float(value)
                if 0 < result < 1e12:
                    return result
            except (TypeError, ValueError):
                pass
    value = event.get('timestamp')
    if not isinstance(value, str) or not value.strip():
        return None
    value = value.strip()
    try:
        dt = datetime.fromisoformat(value.replace('Z', '+00:00'))
        if dt.tzinfo is not None:
            return dt.timestamp()
    except ValueError:
        pass
    # Splunk currently emits 'YYYY-MM-DD HH:MM:SS <zone>'.
    abbreviations = {
        'UTC': 0, 'GMT': 0, 'CST': -6, 'CDT': -5,
        'EST': -5, 'EDT': -4, 'MST': -7, 'MDT': -6,
        'PST': -8, 'PDT': -7,
    }
    pieces = value.rsplit(' ', 1)
    if len(pieces) == 2 and pieces[1].upper() in abbreviations:
        try:
            dt = datetime.strptime(pieces[0], '%Y-%m-%d %H:%M:%S')
            zone = timezone(timedelta(hours=abbreviations[pieces[1].upper()]))
            return dt.replace(tzinfo=zone).timestamp()
        except ValueError:
            return None
    return None  # Unknown timezone: do not invent timing evidence.


def _source(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    try:
        ip = ip_address(value)
        if ip.is_loopback or ip.is_unspecified:
            return None  # Avoid interpreting 127.0.0.1 as a user source.
        return str(ip)
    except ValueError:
        return None


def normalize_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Normalize available events for internal correlation (not an AI payload)."""
    results = []
    seen = set()
    for raw in events:
        if not isinstance(raw, dict):
            continue
        ref = raw.get('id')
        if not isinstance(ref, str) or not ref or ref in seen:
            continue
        seen.add(ref)
        event_type = str(raw.get('event_type') or '').upper()
        account = raw.get('username')
        if not isinstance(account, str) or account.strip().lower() in ('', 'unknown', 'none'):
            account = None
        else:
            account = account.strip().casefold()
        result = str(raw.get('status') or raw.get('result') or 'UNKNOWN').upper()
        results.append({
            'ref': ref,
            'type': event_type if event_type in ALLOWED_TYPES else 'OTHER_IAM_EVENT',
            'result': result if result in ALLOWED_RESULTS else 'UNKNOWN',
            'epoch': _epoch(raw),
            'account': account,
            'source': _source(raw.get('source_ip')),
            # Never treat a raw user-supplied role as verified.
            'privilege': str(raw.get('verified_account_privilege', '')).lower()
            if raw.get('account_privilege_verified') is True
            and raw.get('verified_account_privilege') in ('admin', 'standard')
            else 'unknown',
        })
    # Untimed activity remains available for context, but cannot support timed rules.
    return sorted(results, key=lambda e: (e['epoch'] is None, e['epoch'] or 0, e['ref']))


def _detection(kind: str, subject: str, evidence: list[dict[str, Any]],
               severity: str, explanation: str, internal_mitre: str) -> dict[str, Any]:
    refs = sorted({e['ref'] for e in evidence})
    # Stable for this exact evidence set; a future persisted workflow will merge windows.
    signature = '|'.join([kind, subject, *refs])
    return {
        'id': 'DET-' + sha256(signature.encode()).hexdigest()[:20],
        'detection_type': kind,
        'severity': severity,
        'explanation': explanation,
        'event_ids': refs,
        'event_count': len(refs),
        # The technique mapping stays internal to development documentation.
        '_mitre_technique': internal_mitre,
    }




def _episodes_with_gaps(events: list[dict[str, Any]], window_seconds: int) -> list[list[dict[str, Any]]]:
    """Group chronological activity without joining unrelated distant episodes."""
    episodes: list[list[dict[str, Any]]] = []
    for event in sorted(events, key=lambda e: (e['epoch'], e['ref'])):
        if not episodes or event['epoch'] - episodes[-1][-1]['epoch'] > window_seconds:
            episodes.append([])
        episodes[-1].append(event)
    return episodes


def _strongest_recent(events: list[dict[str, Any]], window_seconds: int) -> list[dict[str, Any]]:
    """Select one densest rolling interval, rather than a loosely chained episode."""
    best: list[dict[str, Any]] = []
    for end in events:
        recent = [e for e in events if end['epoch'] - window_seconds <= e['epoch'] <= end['epoch']]
        if len(recent) > len(best):
            best = recent
    return best

def detect_patterns(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Recognize initial MITRE-informed behaviors, not prove an attack occurred."""
    return detect_patterns_normalized(normalize_events(events))


def detect_patterns_normalized(normalized: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Correlate trusted internal normalized events; no raw IPs required."""
    timed = [e for e in normalized if e['epoch'] is not None]
    by_account = defaultdict(list)
    by_source = defaultdict(list)
    for event in timed:
        if event['account']:
            by_account[event['account']].append(event)
        if event['source']:
            by_source[event['source']].append(event)

    detections = {}
    for account, activity in by_account.items():
        failures_for_account = [e for e in activity if e['type'] == 'LOGIN_FAILURE']
        # Identify independent failure episodes rather than collapsing two
        # separate attacks on the same account into a single detection.
        episodes = []
        for event in failures_for_account:
            if not episodes or event['epoch'] - episodes[-1][-1]['epoch'] > WINDOW_5M:
                episodes.append([])
            episodes[-1].append(event)
        for episode in episodes:
            strongest = []
            for current in episode:
                recent = [e for e in episode
                          if current['epoch'] - WINDOW_5M <= e['epoch'] <= current['epoch']]
                if len(recent) > len(strongest):
                    strongest = recent
            if len(strongest) >= 5:
                severity = 'HIGH' if any(e['privilege'] == 'admin' for e in strongest) else 'MEDIUM'
                result = _detection(
                    'REPEATED_LOGIN_FAILURES', account, strongest, severity,
                    f'{len(strongest)} failed logins observed within 5 minutes.', 'T1110'
                )
                detections[('failures', account, episode[0]['ref'])] = result
        for current in activity:
            if current['type'] != 'LOGIN_SUCCESS' or not current['source']:
                continue
            matching_failures = [
                e for e in failures_for_account
                if e['source'] == current['source']
                and current['epoch'] - WINDOW_5M <= e['epoch'] < current['epoch']
            ]
            if len(matching_failures) >= 3:
                severity = 'HIGH' if current['privilege'] == 'admin' else 'MEDIUM'
                detections[('success_after_failures', account, current['ref'])] = _detection(
                    'SUCCESS_AFTER_FAILURES', account, matching_failures + [current], severity,
                    'Successful login after multiple failures from the same source '
                    'within 5 minutes; compromise is not confirmed.', 'T1110'
                )

    # Phase 7: rapid cross-country authentication.
    # Only verified geographic evidence can trigger this rule.
    # Country changes alone do not establish impossible travel.
    for account, activity in by_account.items():
        verified_logins = [
            e for e in activity
            if e['type'] == 'LOGIN_SUCCESS'
            and e['result'] == 'SUCCESS'
            and e.get('geo_status') == 'VERIFIED'
            and isinstance(e.get('geo_country'), str)
            and e['geo_country'].strip()
        ]

        verified_logins.sort(key=lambda e: (e['epoch'], e['ref']))

        for index, current in enumerate(verified_logins):
            previous = next((
                e for e in reversed(verified_logins[:index])
                if current['epoch'] - e['epoch'] <= WINDOW_5M
                and e['geo_country'].strip().casefold()
                    != current['geo_country'].strip().casefold()
            ), None)

            if previous is None:
                continue

            detections[('cross_country', account, current['ref'])] = _detection(
                'RAPID_CROSS_COUNTRY_LOGINS',
                account,
                [previous, current],
                'MEDIUM',
                'Successful logins for one account were observed from '
                'different verified countries within 5 minutes; '
                'account compromise and travel feasibility are not established.',
                ''
            )

    for source, activity in by_source.items():
        source_failures = [e for e in activity if e['type'] == 'LOGIN_FAILURE' and e['account']]
        episodes = []
        for event in source_failures:
            if not episodes or event['epoch'] - episodes[-1][-1]['epoch'] > WINDOW_5M:
                episodes.append([])
            episodes[-1].append(event)
        for episode in episodes:
            strongest, strongest_accounts = [], set()
            for current in episode:
                recent = [e for e in episode
                          if current['epoch'] - WINDOW_5M <= e['epoch'] <= current['epoch']]
                distinct_accounts = {e['account'] for e in recent}
                if len(distinct_accounts) > len(strongest_accounts):
                    strongest, strongest_accounts = recent, distinct_accounts
            if len(strongest_accounts) >= 5:
                result = _detection(
                    'POSSIBLE_PASSWORD_SPRAYING', source, strongest,
                    'HIGH' if len(strongest_accounts) >= 10 else 'MEDIUM',
                    f'Failed logins against {len(strongest_accounts)} distinct accounts '
                    'from one observed source within 5 minutes.', 'T1110.003'
                )
                detections[('spraying', source, episode[0]['ref'])] = result

    # Phase 5: authorization abuse and account-creation patterns.
    # We intentionally do NOT treat a single IAM event as evidence of an attack.
    # No actor / target inference is made from usernames or unverified role fields.
    for account, activity in by_account.items():
        denied = [e for e in activity if e['type'] in ('UNAUTHORIZED_ACCESS', 'ACCESS_DENIED')
                  and e['result'] != 'SUCCESS']

        # Prefer the correlated post-login pattern over a second alert for
        # the same denial episode. This remains stable as more events arrive.
        post_login_refs: set[str] = set()
        for login in activity:
            if login['type'] != 'LOGIN_SUCCESS' or not login['source']:
                continue
            after = [e for e in denied if e['source'] == login['source']
                     and login['epoch'] < e['epoch'] <= login['epoch'] + WINDOW_5M]
            if len(after) >= 2:
                post_login_refs.update(e['ref'] for e in after)
                severity = ('HIGH' if login['privilege'] == 'admin'
                            or len(after) >= 5 else 'MEDIUM')
                detections[('denials_after_login', account, login['ref'])] = _detection(
                    'AUTHORIZATION_DENIALS_AFTER_LOGIN', account, [login, *after], severity,
                    f'{len(after)} authorization denials followed a successful login '
                    'from the same observed source within 5 minutes; '
                    'potentially suspicious access.',
                    ''  # Specific ATT&CK technique is not established.
                )

        for episode in _episodes_with_gaps(denied, WINDOW_5M):
            strongest = _strongest_recent(episode, WINDOW_5M)
            if len(strongest) >= 3 and not any(e['ref'] in post_login_refs for e in strongest):
                severity = ('HIGH' if len(strongest) >= 5
                            or any(e['privilege'] == 'admin' for e in strongest) else 'MEDIUM')
                detections[('unauthorized', account, episode[0]['ref'])] = _detection(
                    'REPEATED_UNAUTHORIZED_ACCESS', account, strongest, severity,
                    f'{len(strongest)} observed authorization denials for one account '
                    'within 5 minutes; intent is not established.',
                    ''  # Insufficient evidence for a specific ATT&CK technique.
                )

    # Account creation can be legitimate administrator activity. The username on
    # ACCOUNT_CREATED may identify the actor or the target, so do not assume
    # distinct usernames represent distinct newly created accounts.
    # Only correlate creation events by a usable, shared observed source.
    for source, activity in by_source.items():
        creations = [e for e in activity if e['type'] == 'ACCOUNT_CREATED'
                     and e['result'] == 'SUCCESS']
        for episode in _episodes_with_gaps(creations, WINDOW_10M):
            strongest = _strongest_recent(episode, WINDOW_10M)
            if len(strongest) >= 3:
                severity = 'HIGH' if len(strongest) >= 6 else 'MEDIUM'
                detections[('creation', source, episode[0]['ref'])] = _detection(
                    'POSSIBLE_ACCOUNT_CREATION_BURST', source, strongest, severity,
                    f'{len(strongest)} account-creation events from one observed source '
                    'within 10 minutes; may reflect authorized bulk provisioning.',
                    'T1136'
                )
    return list(detections.values())


def build_privacy_safe_window(
    events: list[dict[str, Any]], anchor_event_id: str, hours: int = 24
) -> dict[str, Any]:
    """Build an ordered, allowlisted context for AI; no raw identities, IPs, or dates.

    Includes otherwise normal-looking events. Aliases are local to this window,
    avoiding disclosure of stable account or IP tokens to an AI provider.
    """
    return build_privacy_safe_window_normalized(normalize_events(events), anchor_event_id, hours)


def build_privacy_safe_window_normalized(
    normalized: list[dict[str, Any]], anchor_event_id: str, hours: int = 24
) -> dict[str, Any]:
    """Build safe window from HMAC-correlated internal stored events."""
    anchor = next((e for e in normalized if e['ref'] == anchor_event_id), None)
    if anchor is None:
        raise ValueError('Anchor event not found')
    if hours not in (1, 24):
        raise ValueError('Supported context windows: 1 or 24 hours')
    if anchor['epoch'] is not None:
        related = [
            e for e in normalized
            if e['epoch'] is not None and anchor['epoch'] - hours * 3600 <= e['epoch'] <= anchor['epoch']
            and (
                e['ref'] == anchor['ref']
                or (anchor['account'] is not None and e['account'] == anchor['account'])
                or (anchor['source'] is not None and e['source'] == anchor['source'])
            )
        ]
    else:
        related = [anchor]
    account_aliases, source_aliases = {}, {}
    sanitized = []
    earliest = related[0]['epoch'] if related else None
    for index, event in enumerate(related):
        account = event['account']
        source = event['source']
        if account is not None and account not in account_aliases:
            account_aliases[account] = f'A{len(account_aliases) + 1}'
        if source is not None and source not in source_aliases:
            source_aliases[source] = f'S{len(source_aliases) + 1}'
        sanitized.append({
            'ref': f'e{index + 1}',
            'type': event['type'],
            'result': event['result'],
            'minute_offset': int((event['epoch'] - earliest) // 60)
            if event['epoch'] is not None and earliest is not None else None,
            'account': account_aliases.get(account),
            'source': source_aliases.get(source),
            'verified_privilege': event['privilege'],
        })
    return {
        'context_window_hours': hours,
        'evidence_time_available': anchor['epoch'] is not None,
        'events': sanitized,
        # Internal local reference mapping, deliberately not part of the AI payload.
        '_event_ref_map': {f'e{i + 1}': e['ref'] for i, e in enumerate(related)},
    }


def ai_payload_from_window(window: dict[str, Any]) -> dict[str, Any]:
    """Explicit outbound allowlist; never serialize '_event_ref_map' to OpenAI."""
    return {
        'context_window_hours': window['context_window_hours'],
        'evidence_time_available': window['evidence_time_available'],
        'events': window['events'],
    }
