"""HTTP request boundaries for DEDEKTIF X's local, privileged control center.

The existing dashboard has privileged network actions but no user account login.
Until real authentication and RBAC ship, it MUST stay local-only. Checks also
reject browser cross-site POSTs, DNS rebinding via Host, and large request bodies.
"""
import ipaddress
from urllib.parse import urlsplit

MAX_JSON_BYTES = 64 * 1024


def is_loopback_bind(host):
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host.lower() == "localhost" and host == host.strip()


def valid_local_host_header(host):
    if not isinstance(host, str) or not host or "," in host or "@" in host or "/" in host:
        return False
    try:
        parsed = urlsplit("//" + host)
        hostname = parsed.hostname
        _ = parsed.port
    except ValueError:
        return False
    return hostname in ("localhost", "127.0.0.1", "::1") and (
        parsed.path == "" and parsed.query == "" and parsed.fragment == ""
    )


def request_denial(method, headers, *, client_ip="127.0.0.1"):
    """Return (HTTP code, reason) or None; independent of any HTTP server."""
    try:
        if not ipaddress.ip_address(client_ip).is_loopback:
            return 403, "Local client only"
    except ValueError:
        return 403, "Local client only"
    host = headers.get("Host", "")
    if not valid_local_host_header(host):
        return 403, "Invalid local Host"
    origin = headers.get("Origin")
    if origin:
        try:
            parsed = urlsplit(origin)
            valid = parsed.scheme == "http" and valid_local_host_header(parsed.netloc)
            same_port = parsed.port == urlsplit("//" + host).port
            same_host = parsed.hostname == urlsplit("//" + host).hostname
            if not (valid and same_port and same_host and parsed.path == ""):
                return 403, "Cross-origin requests forbidden"
        except ValueError:
            return 403, "Invalid origin"
    site = headers.get("Sec-Fetch-Site", "").lower()
    if site in ("cross-site", "same-site"):
        return 403, "Cross-site requests forbidden"
    if method == "POST":
        raw_length = headers.get("Content-Length")
        if raw_length is None or not raw_length.isdecimal():
            return 411, "Content-Length required"
        length = int(raw_length)
        if length > MAX_JSON_BYTES:
            return 413, "JSON body too large"
        if length and headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
            return 415, "JSON Content-Type required"
    return None
