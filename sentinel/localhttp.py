"""Request guard for Sentinel's loopback HTTP services (dashboard, remote gateway)."""

from __future__ import annotations

import ipaddress
import urllib.parse
from typing import Mapping


def _is_loopback(host: str | None) -> bool:
    if not host:
        return False
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def is_local_request(headers: Mapping[str, str], listen_host: str) -> bool:
    """Reject requests a web page could trigger. A DNS-rebinding page sends its own name in `Host`, and a cross-site
    request carries a foreign `Origin`. Skipped when the user chose to listen on a non-loopback address."""
    if not _is_loopback(listen_host):
        return True
    lowered = {k.lower(): v for k, v in headers.items()}
    try:
        host = urllib.parse.urlsplit("//" + lowered.get("host", "")).hostname
        origin = lowered.get("origin")
        origin_ok = origin is None or _is_loopback(urllib.parse.urlsplit(origin).hostname)
    except ValueError:
        return False
    return _is_loopback(host) and origin_ok
