"""Connect to upstream servers, through the user's own HTTP proxy when the environment names one.

This is about the network that Sentinel runs in (an office or CI proxy), not about the wrapped server: the server's
proxy variables are always replaced with Sentinel's own, and every rule is checked before a connection is opened here.
"""

from __future__ import annotations

import base64
import ipaddress
import os
import socket
import urllib.parse
import urllib.request
from typing import Mapping

CONNECT_TIMEOUT = 20.0


def proxy_for(scheme: str, host: str, env: Mapping[str, str] | None = None) -> str | None:
    """URL of the proxy to use for this destination, or None for a direct connection."""
    names = {k.lower(): v for k, v in (os.environ if env is None else env).items() if k.lower().endswith("_proxy") and v}
    # Lower-case spellings win, as in curl and Python.
    names.update({k: v for k, v in (os.environ if env is None else env).items() if k.endswith("_proxy") and v})
    url = names.get(f"{scheme}_proxy") or names.get("all_proxy")
    if not url or _is_loopback(host):
        return None
    if urllib.request.proxy_bypass_environment(host, {"no": names.get("no_proxy", "")}):
        return None
    return url if "://" in url else f"http://{url}"


def _is_loopback(host: str) -> bool:
    if host.lower().rstrip(".") == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def _authority(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def open_tunnel(host: str, port: int, *, scheme: str = "https", env: Mapping[str, str] | None = None) -> socket.socket:
    """TCP connection to host:port. Through a proxy this uses CONNECT, so TLS still ends at the real server."""
    proxy = proxy_for(scheme, host, env)
    if proxy is None:
        return socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
    parts = urllib.parse.urlsplit(proxy)
    if parts.scheme != "http" or not parts.hostname:
        raise OSError(f"unsupported upstream proxy type '{parts.scheme}' (only http:// proxies work)")
    sock = socket.create_connection((parts.hostname, parts.port or 80), timeout=CONNECT_TIMEOUT)
    try:
        target = _authority(host, port)
        head = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
        if parts.username is not None:
            login = f"{urllib.parse.unquote(parts.username)}:{urllib.parse.unquote(parts.password or '')}"
            head += f"Proxy-Authorization: Basic {base64.b64encode(login.encode()).decode()}\r\n"
        sock.sendall(f"{head}\r\n".encode("latin-1"))
        reply = bytearray()
        while b"\r\n\r\n" not in reply:
            # One byte at a time: anything after the blank line already belongs to the tunnel.
            byte = sock.recv(1)
            if not byte or len(reply) > 65536:
                raise OSError("upstream proxy closed the connection")
            reply += byte
        status = bytes(reply).split(b"\r\n", 1)[0].decode("latin-1")
        if status.split(" ")[1:2] != ["200"]:
            raise OSError(f"upstream proxy refused {target}: {status}")
        return sock
    except BaseException:
        sock.close()
        raise
