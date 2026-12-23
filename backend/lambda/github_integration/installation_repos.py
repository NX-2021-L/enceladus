"""installation_repos.py -- the list of repos the GitHub App installation covers.

ENC-TSK-T98 (ENC-PLN-109 W1-C2; BRD DOC-DAA271DB76AF sections 5.2 and 5.3). The code.repos
action lists every repo the installation covers so that an unclassified one shows, and nothing
else exposes that list to the MCP server.

GET /api/v1/github/code/installation-repos, internal-key callers only. The answer is names and
a count and nothing else: ``{"success": true, "repos": ["owner/name", ...], "count": N}``. No
description, visibility, URL or token. Every page of GitHub's /installation/repositories is read;
a failed page, an oversize walk, a count that does not match GitHub's total, or a name that is not
``owner/name`` fails the whole call with UPSTREAM_GITHUB, never a partial list. A good answer is
kept in the container for a few minutes; a failure is never cached.

The module never sees a token. The caller hands in ``list_repos``, one function that mints the
listing token, walks the pages with it and returns the names; the token lives and dies inside that
function, and only the names are cached here.
"""

from __future__ import annotations

import logging
import re
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

import code_snapshot as _cs

logger = logging.getLogger(__name__)

CACHE_TTL_SECONDS = 300.0
PER_PAGE = 100
MAX_PAGES = 50  # 5000 repos; past this the walk fails rather than truncating
_REPO_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")

# One list per container: (fetched_at, names). Tests pass their own cache dict.
_CACHE: Dict[str, Any] = {"at": 0.0, "repos": None}


def _upstream(message: str, **details: Any) -> "_cs.FillError":
    return _cs.FillError(502, "UPSTREAM_GITHUB", message, **details)


def _read_json(stream: Any, limit: int = 4 * 1024 * 1024) -> Any:
    import json

    try:
        raw = stream.read(limit) or b""
    finally:
        try:
            stream.close()
        except Exception:  # noqa: BLE001
            pass
    try:
        return json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise _upstream("GitHub returned a page that is not JSON") from None


def list_installation_repos(api_base: str, transport: Any, token: str) -> List[str]:
    """Walk every page. Raises FillError(502 UPSTREAM_GITHUB) on any failure, never returns partial."""
    names: List[str] = []
    seen = set()
    total: Optional[int] = None
    for page in range(1, MAX_PAGES + 1):
        url = f"{api_base}/installation/repositories?per_page={PER_PAGE}&page={page}"
        status, _hdrs, body = transport.request(
            url,
            {
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token}",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "enceladus-installation-repos",
            },
            15,
        )
        if status != 200:
            try:
                body.close()
            except Exception:  # noqa: BLE001
                pass
            # A 403 is reported as GitHub's status, not as an authorization defect (ENC-LSN-074).
            raise _upstream(f"GitHub answered {status} on page {page} of the installation's repositories", upstream_status=status)
        data = _read_json(body)
        repos = data.get("repositories") if isinstance(data, Mapping) else None
        if not isinstance(repos, list):
            raise _upstream(f"page {page} has no repositories list")
        if total is None and isinstance(data.get("total_count"), int):
            total = data["total_count"]
        for item in repos:
            full = item.get("full_name") if isinstance(item, Mapping) else None
            if not isinstance(full, str) or not _REPO_NAME_RE.match(full):
                raise _upstream(f"page {page} holds a repository with no usable name")
            key = full.lower()
            if key not in seen:
                seen.add(key)
                names.append(full)
        if len(repos) < PER_PAGE:
            break
    else:
        raise _upstream(f"the installation lists more than {MAX_PAGES * PER_PAGE} repositories")
    if total is not None and total != len(names):
        raise _upstream(f"read {len(names)} repositories but GitHub reports {total}")
    return sorted(names, key=str.lower)


def handle(
    claims: Optional[Mapping[str, Any]],
    *,
    list_repos: Callable[[], List[str]],
    cache: Optional[Dict[str, Any]] = None,
    now: Callable[[], float] = time.time,
) -> Tuple[int, Dict[str, Any]]:
    """GET /api/v1/github/code/installation-repos. Returns (status, body); the caller wraps it."""
    if (claims or {}).get("auth_mode") != "internal-key":
        return 403, {"success": False, "error": {"code": "PERMISSION_DENIED", "message": "the installation repo list is for internal callers"}}
    cache = _CACHE if cache is None else cache
    t = now()
    if cache.get("repos") is not None and (t - float(cache.get("at", 0.0))) < CACHE_TTL_SECONDS:
        repos = cache["repos"]
        return 200, {"success": True, "repos": list(repos), "count": len(repos)}
    try:
        repos = list(list_repos())
        cache["at"], cache["repos"] = t, tuple(repos)
        logger.info("installation_repos listed count=%d", len(repos))
        return 200, {"success": True, "repos": repos, "count": len(repos)}
    except _cs.FillError as exc:
        return exc.status, {"success": False, "error": _cs.error_body(exc)}
    except Exception as exc:  # noqa: BLE001 - never leak internals or a token into the response
        logger.error("installation_repos failed: %s", type(exc).__name__)
        return 502, {"success": False, "error": {"code": "UPSTREAM_GITHUB", "message": "the installation's repositories could not be listed"}}


__all__ = ["CACHE_TTL_SECONDS", "handle", "list_installation_repos"]
