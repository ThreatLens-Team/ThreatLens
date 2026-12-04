"""Privacy-conscious geographic evidence validation for IAM detection.

This module does not perform IP lookup or make network requests.
It accepts geographic information supplied by a trusted enrichment
pipeline and rejects unsupported geographic evidence.
"""

from __future__ import annotations

import ipaddress
import re


def validate_geo_evidence(
    source_ip: str | None,
    country: str | None,
    *,
    trusted_source: bool = False,
) -> dict:
    """Return coarse geographic evidence without retaining the IP.

    trusted_source must come from verified infrastructure configuration,
    never from a field supplied by an IAM client.
    """

    def unknown(reason: str) -> dict:
        return {
            "country": None,
            "geo_status": reason,
        }

    if not trusted_source:
        return unknown("UNVERIFIED_SOURCE")

    if not isinstance(source_ip, str) or not source_ip.strip():
        return unknown("MISSING_IP")

    try:
        ip = ipaddress.ip_address(source_ip.strip())

        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped

    except ValueError:
        return unknown("INVALID_IP")

    if not ip.is_global:
        return unknown("NON_PUBLIC_IP")

    if not isinstance(country, str):
        return unknown("LOCATION_UNKNOWN")

    normalized = country.strip()

    if (
        not normalized
        or len(normalized) > 80
        or normalized.lower() in {"unknown", "none", "null", "n/a"}
        or not re.fullmatch(r"[A-Za-z][A-Za-z .'-]*", normalized)
    ):
        return unknown("LOCATION_UNKNOWN")

    return {
        "country": normalized,
        "geo_status": "VERIFIED",
    }
