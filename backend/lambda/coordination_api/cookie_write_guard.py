"""ENC-TSK-U15 / ENC-ISS-963: one request guard for cookie-authenticated writes.

A browser attaches the session cookie to a request any page can start, so a write that is
authenticated by the cookie alone must show it was not forged: an HTML form can send neither
Content-Type application/json nor a custom header, and a script on another site cannot send
either without a CORS preflight.

One source, shipped to deploy_decide, deploy_intake and auth_refresh by their .build_extras
(no shared-layer publish). No dependencies; the only state is what the caller passes in.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping, Optional, Set, Tuple

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def allowed_origins(*values: Optional[str]) -> Set[str]:
    """https origins named by the values (URLs or comma lists of them). Configuration only:
    a same-origin page needs no entry, its browser says Sec-Fetch-Site: same-origin."""
    out: Set[str] = set()
    for value in values:
        for part in str(value or "").split(","):
            part = part.strip()
            if not part.startswith("https://"):
                continue
            host = part[len("https://"):].split("/", 1)[0].strip()
            if host and "@" not in host:
                out.add(f"https://{host}")
    return out


def check(
    method: str,
    headers: Optional[Mapping[str, Any]],
    origins: Iterable[str],
    cookie_authenticated: bool,
) -> Optional[Tuple[int, str, str]]:
    """None to let the request through, else (status, reason, message)."""
    if not cookie_authenticated or str(method or "").upper() in SAFE_METHODS:
        return None
    seen = {str(k).lower(): str(v or "").strip() for k, v in (headers or {}).items()}

    content_type = seen.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type != "application/json" and not seen.get("x-requested-with"):
        return (415, "content_type_required",
                "Content-Type must be application/json, or send X-Requested-With.")

    fetch_site = seen.get("sec-fetch-site", "").lower()
    if fetch_site == "same-origin":
        return None
    if "origin" in seen:
        origin = seen["origin"].rstrip("/")
        allowed = origin != "null" and origin in set(origins)
    else:
        allowed = fetch_site != "cross-site"
    if not allowed:
        return (403, "origin_not_allowed", "This origin may not make changes.")
    return None
