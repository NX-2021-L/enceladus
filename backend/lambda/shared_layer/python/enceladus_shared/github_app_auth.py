"""enceladus_shared.github_app_auth — GitHub App JWT + installation-token auth.

Centralizes GitHub App authentication for the Enceladus Lambdas that call
the GitHub REST API using App-installation credentials and carry the shared
layer (checkout_service, deploy_decide, auth_refresh). Before ENC-TSK-O07
each of these carried its own copy of ``_generate_app_jwt()`` /
``_get_installation_token()`` (some cached, some minted fresh on every call,
with drifting defaults) — this module is the single hardened implementation
they now import.

NOT migrated: github_integration. It still carries its own local
``_generate_app_jwt()`` / ``_get_installation_token()`` deliberately.
``enceladus_shared`` only reaches a Lambda via an attached Lambda layer, and
the live ``devops-github-integration`` function has zero layers attached —
it is Gen2-managed with no CFN resource in this repo, and the Gen2 build
workflow (.github/workflows/_build.yml) does not vendor this package into
its artifact. Importing this module there today would fail at cold start
with ``Runtime.ImportModuleError: No module named 'enceladus_shared'`` on
every invocation (the ENC-ISS-566 crash-loop class). Migrating
github_integration requires attaching the shared layer (or vendoring the
package into its build) first — that is out of scope for ENC-TSK-O07.

Hardened semantics (mirrors ENC-TSK-O03 / ENC-ISS-621 C4):
    - Installation-token cache expiry is derived from the mint response's
      ``expires_at`` field (ISO 8601), not an assumed now+3600 — falling
      back to now+3600 only when the field is absent or unparseable. A 300s
      refresh buffer is applied before that expiry.
    - ``github_request()`` re-mints the installation token and retries the
      call ONCE when the API returns 401/403 — but only when the token
      currently in use is at least 60s old (the "age floor"). A 401/403 on a
      token minted <60s ago is a genuine authorization problem, not
      staleness, so it is surfaced immediately instead of looping. At most
      one re-mint happens per call, ever.
    - Every failed GitHub call logs one ``github_validation_fail`` line
      (endpoint, status, msg, token_age_s, repo, sha). Every successful mint
      logs the token's ``expires_at`` and the sorted KEYS of the returned
      ``permissions`` object (never the values).

Callers own their own environment variables (``GITHUB_APP_ID``,
``GITHUB_INSTALLATION_ID``, ``GITHUB_PRIVATE_KEY_SECRET``, region, API base)
and build a ``GitHubAppConfig`` once at module load, preserving whatever
per-lambda defaults they already had. This module reads no environment
variables and performs no I/O at import time.

Scoped mints (ENC-TSK-T63-0B, BRD DOC-DAA271DB76AF section 5.1 / D-09):
    ``get_installation_token(config, scope=None)`` accepts a scope, which is
    repository NAMES plus a permission map, and sends it in the body of the
    mint request. Without a body GitHub issues a token carrying the App's
    whole permission grid on every repository of the installation. With one,
    the token carries only what the scope names.

    - ``scope=None`` is byte-for-byte today's behaviour: no request body, the
      same cache entry, the same log line. Callers pinned to an older layer
      version never pass a scope, so they are unaffected.
    - The token cache key is (App id, installation id, normalized scope).
    - A scoped mint logs the repository count and the permission KEYS. Never a
      token, never a permission value.
    - A scope that asks for a permission the App does not hold, or a higher
      level than it holds, fails closed with ``PermissionOutsideGridError``
      BEFORE any network call. A scope that is malformed (no repositories, no
      permissions, a name that is not a bare repository name) fails closed
      with ``InvalidScopeError``. A token that comes back wider than the scope
      asked for is discarded with ``ScopeNotHonoredError``.
    - Every call site added by ENC-PLN-109 must pass a scope. The unit test
      ``ScopeCallSiteGuardTests`` (test_github_app_auth.py) scans the tree and
      fails the build when one does not.

Part of ENC-TSK-O07: extract shared enceladus_shared.github_app_auth
(ENC-ISS-621 C4).
"""

from __future__ import annotations

import json
import logging
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType
from typing import Any, Dict, Mapping, Optional, Sequence, Tuple, Union

try:
    import jwt

    _JWT_AVAILABLE = True
except Exception:  # noqa: BLE001 — mirrors enceladus_shared.auth's ENC-ISS-198 handling
    # ENC-ISS-198 / ENC-TSK-D22: log the import failure so operators can
    # diagnose PyJWT/cryptography ABI mismatches in CloudWatch instead of
    # chasing the downstream "JWT library not available" message. logger is
    # not yet defined at module-load time, so use logging.getLogger directly.
    import logging as _enc_iss_198_logging

    _enc_iss_198_logging.getLogger(__name__).exception(
        "PyJWT import failed at module load — GitHub App auth will be disabled "
        "(ENC-ISS-198: usually a shared-layer .so ABI mismatch with the function runtime)"
    )
    _JWT_AVAILABLE = False

from enceladus_shared.aws_clients import _get_secretsmanager

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Tunables (ENC-TSK-O03 hardened semantics)
# ---------------------------------------------------------------------------

_REFRESH_BUFFER_S: float = 300.0  # re-mint this long before the parsed expiry
_REMINT_AGE_FLOOR_S: float = 60.0  # only re-mint-and-retry on 401/403 past this token age
_FALLBACK_TOKEN_TTL_S: float = 3600.0  # used when expires_at is missing/unparseable
_PRIVATE_KEY_TTL_S: float = 3600.0  # re-fetch private key from Secrets Manager every hour
_JWT_CLOCK_SKEW_S: int = 60
_JWT_TTL_S: int = 9 * 60  # 9 minutes, under GitHub's 10-minute max


@dataclass(frozen=True)
class GitHubAppConfig:
    """Per-lambda GitHub App identity + endpoint configuration.

    Each Lambda builds one of these from its own environment variables
    (preserving that Lambda's own defaults) and passes it to every call —
    this module does not read environment variables itself.
    """

    app_id: str
    installation_id: str
    private_key_secret: str
    region: Optional[str] = None
    api_base: str = "https://api.github.com"


# ---------------------------------------------------------------------------
# Private key cache (keyed by secret name, so multiple configs can share it)
# ---------------------------------------------------------------------------

_private_key_cache: Dict[str, Tuple[str, float]] = {}


def _get_private_key(config: GitHubAppConfig) -> str:
    """Fetch (and cache) the App's private key from Secrets Manager."""
    now = time.time()
    cached = _private_key_cache.get(config.private_key_secret)
    if cached and (now - cached[1]) < _PRIVATE_KEY_TTL_S:
        return cached[0]
    sm = _get_secretsmanager(config.region)
    resp = sm.get_secret_value(SecretId=config.private_key_secret)
    key = resp["SecretString"]
    _private_key_cache[config.private_key_secret] = (key, now)
    return key


# ---------------------------------------------------------------------------
# App JWT
# ---------------------------------------------------------------------------


def generate_app_jwt(config: GitHubAppConfig) -> str:
    """Generate a short-lived RS256 JWT for the GitHub App."""
    if not _JWT_AVAILABLE:
        raise ValueError("PyJWT library not available — cannot generate GitHub App JWT")
    if not config.app_id:
        raise ValueError("GITHUB_APP_ID not configured")
    now = int(time.time())
    payload = {
        "iat": now - _JWT_CLOCK_SKEW_S,
        "exp": now + _JWT_TTL_S,
        "iss": str(config.app_id),
    }
    private_key = _get_private_key(config)
    return jwt.encode(payload, private_key, algorithm="RS256")


# ---------------------------------------------------------------------------
# Scope: repository names + permission map (ENC-TSK-T63-0B, BRD 5.1 / D-09)
# ---------------------------------------------------------------------------

#: The permission grid of the ``enceladus-integration`` App installation, as
#: read live (DOC-6F6EFA297D1E section 1). A scope may ask for any of these at
#: the level shown or lower; anything else fails closed before a request is
#: made. ``administration`` is deliberately absent: the App cannot reach
#: branch protection. When the App's grid changes, this table changes in the
#: same pull request.
APP_PERMISSION_GRID: Mapping[str, str] = MappingProxyType(
    {
        "actions": "write",
        "contents": "write",
        "issues": "write",
        "metadata": "read",
        "organization_hooks": "write",
        "organization_projects": "write",
        "pull_requests": "write",
        "repository_hooks": "write",
        "repository_projects": "write",
        "workflows": "write",
    }
)

_PERMISSION_LEVELS: Mapping[str, int] = MappingProxyType({"read": 1, "write": 2, "admin": 3})
# GitHub attaches ``metadata: read`` to every installation token. It is the
# one permission a response may carry that the scope did not ask for.
_IMPLICIT_PERMISSIONS: Mapping[str, str] = MappingProxyType({"metadata": "read"})
_REPO_NAME_RE = re.compile(r"^[a-z0-9._-]+$")
_PERMISSION_NAME_RE = re.compile(r"^[a-z_]+$")


class GitHubScopeError(ValueError):
    """Base class for every scoped-mint refusal. A ValueError, so callers that
    already catch the mint's ValueError keep catching it."""


class InvalidScopeError(GitHubScopeError):
    """The scope is malformed: no repositories, no permissions, a repository
    that is not a bare name, or an unknown permission level."""


class PermissionOutsideGridError(GitHubScopeError):
    """The scope asks for a permission the App does not hold, or a higher level
    than it holds. Raised before any network call."""


class ScopeNotHonoredError(GitHubScopeError):
    """GitHub returned a token wider than the scope asked for. The token is
    discarded unused and never cached."""


class ScopedMintRefusedError(GitHubScopeError):
    """GitHub refused the scoped mint (for example HTTP 422: a repository or a
    permission the installation does not have)."""


#: ENC-TSK-T98: the one listing scope. ``repositories`` is the string "all" and ``permissions`` is
#: exactly metadata read: a token that can list the repositories the installation covers and read
#: nothing else. It exists for ONE call site (github_integration's installation repo list); the
#: call-site guard in test_github_app_auth.py fails the build on a second. Its token is never
#: cached here. Every other scope still needs a non-empty list of repository names.
ALL_REPOSITORIES = "all"
_ALL_MODE_MARKER = ("@all",)  # not a valid repository name, so it cannot collide with a real one
_ALL_MODE_PERMISSIONS = (("metadata", "read"),)
#: ENC-TSK-U34: the second and last all-repositories set. A create call has no repository to name yet, so
#: its token names none; it can create a repository and read metadata, nothing else. The permission is
#: GitHub's narrow "Repository creation" (no delete, visibility or settings). It is NOT in
#: APP_PERMISSION_GRID, so no scope that names repositories can ever ask for it.
_CREATE_MODE_PERMISSIONS = (("metadata", "read"), ("repository_creation", "write"))
_ALL_MODE_PERMISSION_SETS = (_ALL_MODE_PERMISSIONS, _CREATE_MODE_PERMISSIONS)


@dataclass(frozen=True)
class InstallationScope:
    """A normalized scope: sorted, de-duplicated lower-case repository names and
    a sorted tuple of (permission, level) pairs. Hashable; build one with
    ``normalize_scope`` so validation always runs."""

    repositories: Tuple[str, ...]
    permissions: Tuple[Tuple[str, str], ...]

    def permission_map(self) -> Dict[str, str]:
        return dict(self.permissions)

    @property
    def is_all_repositories(self) -> bool:
        return self.repositories == _ALL_MODE_MARKER

    def request_body(self) -> Dict[str, Any]:
        if self.is_all_repositories:
            # No repositories key: GitHub then covers every repository of the installation, with
            # only the permissions named here.
            return {"permissions": self.permission_map()}
        return {"repositories": list(self.repositories), "permissions": self.permission_map()}


#: The listing scope, ready to pass: ``get_installation_token(config, scope=LIST_INSTALLATION_SCOPE)``.
LIST_INSTALLATION_SCOPE: Mapping[str, Any] = MappingProxyType(
    {"repositories": ALL_REPOSITORIES, "permissions": MappingProxyType({"metadata": "read"})}
)

#: The create scope (ENC-TSK-U34), for ONE call site: coordination_api's apply of an approved repo_add card.
CREATE_REPOSITORY_SCOPE: Mapping[str, Any] = MappingProxyType(
    {"repositories": ALL_REPOSITORIES, "permissions": MappingProxyType(dict(_CREATE_MODE_PERMISSIONS))}
)


ScopeLike = Union[InstallationScope, Mapping[str, Any]]


def normalize_scope(scope: Optional[ScopeLike]) -> Optional[InstallationScope]:
    """Validate and normalize a scope. ``None`` stays ``None`` (unscoped).

    Accepts an ``InstallationScope`` or a mapping with ``repositories`` (bare
    repository names, not ``owner/name``) and ``permissions`` (name -> level).
    Fails closed: ``InvalidScopeError`` for a malformed scope,
    ``PermissionOutsideGridError`` for a permission the App does not hold.
    """
    if scope is None:
        return None
    if isinstance(scope, InstallationScope):
        if scope.is_all_repositories:
            if scope.permissions not in _ALL_MODE_PERMISSION_SETS:
                raise InvalidScopeError(
                    "the all-repositories scope carries exactly metadata read, or exactly the create set"
                )
            return scope
        raw_repos: Any = scope.repositories
        raw_perms: Any = dict(scope.permissions)
    elif isinstance(scope, Mapping):
        raw_repos = scope.get("repositories")
        raw_perms = scope.get("permissions")
    else:
        raise InvalidScopeError("scope must be an InstallationScope or a mapping")

    # ENC-TSK-T98, ENC-TSK-U34: "all" goes with exactly {"metadata": "read"} or exactly the create set.
    # "all" with any other permission set is refused, never narrowed or widened.
    if isinstance(raw_repos, str) and raw_repos == ALL_REPOSITORIES:
        for allowed in _ALL_MODE_PERMISSION_SETS:
            if isinstance(raw_perms, Mapping) and dict(raw_perms) == dict(allowed):
                return InstallationScope(repositories=_ALL_MODE_MARKER, permissions=allowed)
        raise InvalidScopeError(
            "scope.repositories 'all' is allowed only with exactly the permission metadata read, or exactly the create set"
        )

    if isinstance(raw_repos, (str, bytes)) or not isinstance(raw_repos, (list, tuple, set, frozenset)):
        raise InvalidScopeError("scope.repositories must be a list of repository names")
    repos = set()
    for name in raw_repos:
        if not isinstance(name, str):
            raise InvalidScopeError("scope.repositories holds a non-string entry")
        norm = name.strip().lower()
        if "/" in norm:
            raise InvalidScopeError(
                "scope.repositories takes bare repository names, not owner/name"
            )
        if not _REPO_NAME_RE.match(norm):
            raise InvalidScopeError("scope.repositories holds a malformed repository name")
        repos.add(norm)
    if not repos:
        raise InvalidScopeError(
            "scope.repositories is empty; an empty list would widen the token to every repository"
        )

    if not isinstance(raw_perms, Mapping) or not raw_perms:
        raise InvalidScopeError("scope.permissions must be a non-empty mapping")
    perms: Dict[str, str] = {}
    for name, level in raw_perms.items():
        if not isinstance(name, str) or not isinstance(level, str):
            raise InvalidScopeError("scope.permissions holds a non-string entry")
        pname = name.strip().lower()
        plevel = level.strip().lower()
        if not _PERMISSION_NAME_RE.match(pname):
            raise InvalidScopeError("scope.permissions holds a malformed permission name")
        if plevel not in _PERMISSION_LEVELS:
            raise InvalidScopeError(f"scope.permissions[{pname}] is not read, write or admin")
        granted = APP_PERMISSION_GRID.get(pname)
        if granted is None:
            raise PermissionOutsideGridError(
                f"permission '{pname}' is not in the App's grid"
            )
        if _PERMISSION_LEVELS[plevel] > _PERMISSION_LEVELS[granted]:
            raise PermissionOutsideGridError(
                f"permission '{pname}' requested at '{plevel}' but the App holds '{granted}'"
            )
        perms[pname] = plevel

    return InstallationScope(
        repositories=tuple(sorted(repos)),
        permissions=tuple(sorted(perms.items())),
    )


def _response_exceeds_scope(data: Mapping[str, Any], scope: InstallationScope) -> Optional[str]:
    """Return a reason (names only, never a token) when a mint response is wider
    than the scope asked for, else None."""
    if scope.is_all_repositories:
        # The listing or the create token: exactly what was asked, whichever repositories it covers.
        returned = data.get("permissions") or {}
        if dict(returned) != scope.permission_map():
            return "permissions other than exactly the ones asked for"
        return None
    if data.get("repository_selection") == "all":
        return "repository_selection=all"
    returned_repos = data.get("repositories")
    if isinstance(returned_repos, list):
        asked = set(scope.repositories)
        for entry in returned_repos:
            name = str(entry.get("name", "")).lower() if isinstance(entry, dict) else ""
            if name not in asked:
                return "a repository outside the scope"
    asked_perms = scope.permission_map()
    returned_perms = data.get("permissions") or {}
    for pname, plevel in returned_perms.items():
        have = asked_perms.get(pname) or _IMPLICIT_PERMISSIONS.get(pname)
        if have is None:
            return f"permission '{pname}' outside the scope"
        if _PERMISSION_LEVELS.get(str(plevel), 99) > _PERMISSION_LEVELS[have]:
            return f"permission '{pname}' above the scoped level"
    return None


# ---------------------------------------------------------------------------
# Installation token cache + mint (ENC-TSK-O03 hardened expiry)
# ---------------------------------------------------------------------------

_token_cache: Dict[Tuple[str, str], Dict[str, Any]] = {}


def _parse_expires_at(raw: Optional[str]) -> float:
    """Parse a GitHub ``expires_at`` (ISO 8601) into an epoch float.

    Falls back to now + _FALLBACK_TOKEN_TTL_S when absent or unparseable.
    """
    if raw:
        try:
            return datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp()
        except (ValueError, TypeError):
            pass
    return time.time() + _FALLBACK_TOKEN_TTL_S


def _mint_installation_token(
    config: GitHubAppConfig, scope: Optional[InstallationScope] = None
) -> Dict[str, Any]:
    """Exchange an App JWT for a fresh installation access token.

    With ``scope=None`` the request has no body (the token carries the App's
    whole grid, as before) and the log line is unchanged. With a scope the
    repository names and permission map are sent in the request body, and the
    response is checked to be no wider than the scope.

    Logs the token's expires_at and the sorted permission KEYS (never
    values) on every successful mint; a scoped mint also logs the repository
    count and the requested permission keys. Never a token.
    """
    if not config.installation_id:
        raise ValueError("GITHUB_INSTALLATION_ID not configured")

    app_jwt = generate_app_jwt(config)
    url = f"{config.api_base}/app/installations/{config.installation_id}/access_tokens"
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {app_jwt}",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    data_bytes = None
    if scope is not None:
        data_bytes = json.dumps(scope.request_body()).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data_bytes, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        logger.error("GitHub installation token exchange failed: %s %s", exc.code, body)
        if scope is not None:
            raise ScopedMintRefusedError(
                f"GitHub scoped token exchange failed ({exc.code}): {body}"
            ) from exc
        raise ValueError(f"GitHub token exchange failed ({exc.code}): {body}") from exc

    if scope is not None:
        reason = _response_exceeds_scope(data, scope)
        if reason is not None:
            # The token in ``data`` is dropped here: not returned, not cached,
            # not logged.
            logger.error("github_app_token_scope_not_honored reason=%s", reason)
            raise ScopeNotHonoredError(f"GitHub returned a token wider than the scope: {reason}")

    expires_at_raw = data.get("expires_at")
    permissions = data.get("permissions") or {}
    if scope is None:
        logger.info(
            "github_app_token_minted expires_at=%s permission_keys=%s",
            expires_at_raw or "<unset>",
            sorted(permissions.keys()),
        )
    elif scope.is_all_repositories:
        logger.info(
            "github_app_token_minted expires_at=%s permission_keys=%s "
            "scoped=true scope=\"%s\"",
            expires_at_raw or "<unset>",
            sorted(permissions.keys()),
            "all / " + ", ".join(f"{name}:{level}" for name, level in scope.permissions),
        )
    else:
        logger.info(
            "github_app_token_minted expires_at=%s permission_keys=%s "
            "scoped=true repo_count=%d requested_permission_keys=%s",
            expires_at_raw or "<unset>",
            sorted(permissions.keys()),
            len(scope.repositories),
            sorted(name for name, _ in scope.permissions),
        )
    now = time.time()
    return {
        "token": data["token"],
        "minted_at": now,
        "expires_at_epoch": _parse_expires_at(expires_at_raw),
    }


def _cache_key(
    config: GitHubAppConfig, scope: Optional[InstallationScope] = None
) -> Tuple[str, str, Optional[Tuple[Tuple[str, ...], Tuple[Tuple[str, str], ...]]]]:
    """App id, installation id and the normalized scope (None when unscoped).

    Two scopes that differ in any repository, permission or level never share
    a cache entry, and a scoped token is never served to an unscoped caller
    or the reverse."""
    scope_key = None if scope is None else (scope.repositories, scope.permissions)
    return (config.app_id, config.installation_id, scope_key)


def _get_token_entry(
    config: GitHubAppConfig,
    *,
    force_refresh: bool = False,
    scope: Optional[ScopeLike] = None,
) -> Dict[str, Any]:
    """Return the cached token entry, minting a fresh one when stale/forced."""
    norm = normalize_scope(scope)
    key = _cache_key(config, norm)
    now = time.time()
    entry = _token_cache.get(key)
    if (
        not force_refresh
        and entry is not None
        and now < (entry["expires_at_epoch"] - _REFRESH_BUFFER_S)
    ):
        return entry
    entry = _mint_installation_token(config) if norm is None else _mint_installation_token(config, norm)
    if norm is not None and norm.is_all_repositories:
        return entry  # an all-repositories token is never kept here (ENC-TSK-T98, ENC-TSK-U34)
    _token_cache[key] = entry
    return entry


def get_installation_token(
    config: GitHubAppConfig,
    scope: Optional[ScopeLike] = None,
    *,
    force_refresh: bool = False,
) -> str:
    """Get a cached GitHub App installation token, refreshing when near expiry.

    ``scope=None`` mints the App's whole grid, exactly as before. Pass a scope
    (``{"repositories": [...], "permissions": {...}}`` or an
    ``InstallationScope``) to mint a token narrowed to those repositories and
    permissions. Every new call site must pass one (BRD DOC-DAA271DB76AF 5.1).
    """
    return _get_token_entry(config, force_refresh=force_refresh, scope=scope)["token"]


# ---------------------------------------------------------------------------
# GitHub REST calls with 401/403 re-mint-and-retry (ENC-TSK-O03 / ENC-ISS-621 C4)
# ---------------------------------------------------------------------------


def _log_validation_fail(
    endpoint: str,
    status: int,
    msg: str,
    token_age_s: float,
    repo: Optional[str],
    sha: Optional[str],
) -> None:
    logger.warning(
        "github_validation_fail endpoint=%s status=%s msg=%s token_age_s=%.1f repo=%s sha=%s",
        endpoint,
        status,
        msg,
        token_age_s,
        repo or "",
        sha or "",
    )


def _extract_message(body: Any) -> str:
    if isinstance(body, dict):
        return str(body.get("message", body))[:300]
    return str(body)[:300]


def _do_request(
    method: str,
    url: str,
    *,
    token: str,
    timeout: float,
    body: Optional[Dict[str, Any]] = None,
    extra_headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Any]:
    headers: Dict[str, str] = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if extra_headers:
        headers.update(extra_headers)
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            payload = json.loads(raw) if raw else {}
        except (json.JSONDecodeError, TypeError):
            payload = {"error": raw.decode("utf-8", errors="replace")}
        return exc.code, payload
    except Exception as exc:  # noqa: BLE001 — network/timeout errors surfaced as 503
        return 503, {"error": str(exc)}


def github_request(
    config: GitHubAppConfig,
    method: str,
    path: str,
    *,
    body: Optional[Dict[str, Any]] = None,
    timeout: float = 10,
    extra_headers: Optional[Dict[str, str]] = None,
    repo: Optional[str] = None,
    sha: Optional[str] = None,
    scope: Optional[ScopeLike] = None,
) -> Tuple[int, Any]:
    """Call the GitHub REST API with installation-token auth.

    ``scope`` narrows the token the call uses (see ``get_installation_token``);
    the 401/403 re-mint keeps the same scope. ``scope=None`` is unchanged.

    On a 401/403, re-mints the installation token and retries ONCE — but
    only if the token in use is at least ``_REMINT_AGE_FLOOR_S`` seconds
    old (a fresh token failing auth is not a staleness problem, and retrying
    it would loop pointlessly). At most one re-mint happens per call, ever.

    Returns (status_code, parsed_body). Network/timeout errors surface as a
    synthetic 503 rather than raising, matching the pre-extraction behavior
    of the lambdas' own GitHub request helpers.
    """
    url = f"{config.api_base}{path}"
    _norm = normalize_scope(scope)
    if _norm is not None and _norm.is_all_repositories:
        # An all-repositories token never travels through a shared request helper (ENC-TSK-T98, ENC-TSK-U34).
        raise InvalidScopeError("the all-repositories scope is for get_installation_token only")
    entry = _get_token_entry(config, scope=scope)
    status, resp_body = _do_request(
        method, url, token=entry["token"], timeout=timeout, body=body, extra_headers=extra_headers
    )

    if status in (401, 403):
        token_age_s = time.time() - entry["minted_at"]
        _log_validation_fail(path, status, _extract_message(resp_body), token_age_s, repo, sha)
        if token_age_s >= _REMINT_AGE_FLOOR_S:
            entry = _get_token_entry(config, force_refresh=True, scope=scope)
            status, resp_body = _do_request(
                method,
                url,
                token=entry["token"],
                timeout=timeout,
                body=body,
                extra_headers=extra_headers,
            )
            if status in (401, 403):
                token_age_s = time.time() - entry["minted_at"]
                _log_validation_fail(
                    path, status, _extract_message(resp_body), token_age_s, repo, sha
                )

    return status, resp_body
