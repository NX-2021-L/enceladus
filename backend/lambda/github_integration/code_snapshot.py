"""code_snapshot.py -- the snapshot fill: one tarball per commit in S3.

ENC-TSK-T64-0C (BRD DOC-DAA271DB76AF section 5.3 flow steps 1 to 3 and the store,
D-10, A-5, T-5).

``fill`` does three things, in this order, and nothing else:

1. Resolve the repo from the registry (``enceladus_shared.code_repos``, the one
   resolver). An excluded or unclassified repo is refused here, before any GitHub
   call and before any token is minted (A-15, D-17).
2. Resolve the ref to a commit with ONE GitHub call (the repo's default read ref
   from its registry entry, else its default branch).
3. If no snapshot exists for that commit, fetch the commit's tarball with a token
   narrowed to ``contents: read`` on that one repo, and store it at
   ``<prefix>code-snapshots/<owner>/<repo>/<commit>.tar.gz``. If one exists, no
   second GitHub call is made.

No token is ever returned, logged or stored. The function is pure of module-level
AWS work; its collaborators (registry loader, token mint, HTTP transport, S3 client)
are passed in, so the tests run with no network and no credential.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

logger = logging.getLogger(__name__)

SNAPSHOT_SEGMENT = "code-snapshots"
KNOWN_FUNCTIONS = ("devops-github-integration", "devops-github-integration-gamma")
DEFAULT_MAX_BYTES = 150 * 1024 * 1024  # a tarball over this is refused, never stored
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_REF_RE = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")
_NAME_PART_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_GZIP_MAGIC = b"\x1f\x8b"
_CHUNK = 1024 * 256


class FillError(Exception):
    """A refusal or failure with a stable code and the HTTP status to return."""

    def __init__(self, status: int, code: str, message: str, **details: Any):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.details = details


@dataclass
class FillConfig:
    """Where snapshots live. ``prefix`` is the plane's S3 prefix ("" prod, "gamma/" gamma)."""

    bucket: str
    prefix: str
    api_base: str = "https://api.github.com"
    max_bytes: int = DEFAULT_MAX_BYTES
    plane_is_gamma: bool = False

    def snapshot_root(self) -> str:
        return f"{self.prefix}{SNAPSHOT_SEGMENT}/"


def config_from_env(env: Mapping[str, str], function_name: str = "") -> FillConfig:
    """Build the config from the environment, deriving the plane from the function name.

    A gamma function that is configured with a prefix outside ``gamma/`` fails closed:
    gamma writes only under its own prefix (BRD 5.3, store).
    """
    name = function_name or env.get("AWS_LAMBDA_FUNCTION_NAME", "")
    if name not in KNOWN_FUNCTIONS:
        # The plane (and so the prefix and the table) is derived from the function name. A name
        # this module does not know fails closed instead of defaulting to production.
        raise FillError(500, "PLANE_UNKNOWN", "the plane of this function is not known")
    is_gamma = name.endswith("-gamma")
    configured = env.get("S3_ENV_PREFIX")
    prefix = configured if configured is not None else ("gamma/" if is_gamma else "")
    if is_gamma and not prefix.startswith("gamma/"):
        raise FillError(500, "PLANE_PREFIX_MISMATCH", "gamma may write only under its own prefix")
    if not is_gamma and prefix.startswith("gamma/"):
        raise FillError(500, "PLANE_PREFIX_MISMATCH", "this plane is not gamma but is set to the gamma prefix")
    try:
        max_bytes = int(env.get("CODE_SNAPSHOT_MAX_BYTES") or DEFAULT_MAX_BYTES)
    except ValueError:
        max_bytes = DEFAULT_MAX_BYTES
    return FillConfig(
        bucket=env.get("CODE_SNAPSHOT_BUCKET") or env.get("S3_BUCKET") or "jreese-net",
        prefix=prefix,
        api_base=env.get("GITHUB_API_BASE") or "https://api.github.com",
        max_bytes=max(1, max_bytes),
        plane_is_gamma=is_gamma,
    )


def projects_table_name(env: Mapping[str, str], function_name: str = "") -> str:
    name = function_name or env.get("AWS_LAMBDA_FUNCTION_NAME", "")
    if name not in KNOWN_FUNCTIONS:
        raise FillError(500, "PLANE_UNKNOWN", "the plane of this function is not known")
    return env.get("PROJECTS_TABLE") or ("projects-gamma" if name.endswith("-gamma") else "projects")


def snapshot_key(config: FillConfig, repo: str, commit: str) -> str:
    """``<prefix>code-snapshots/<owner>/<repo>/<commit>.tar.gz``; refuses anything off-prefix."""
    owner, _, name = repo.partition("/")
    for part in (owner, name):
        if not part or part in (".", "..") or not _NAME_PART_RE.match(part):
            raise FillError(400, "INVALID_INPUT", "repo is not a plain owner/name")
    if not _SHA_RE.match(commit):
        raise FillError(502, "UPSTREAM_GITHUB", "GitHub did not return a commit id")
    key = f"{config.snapshot_root()}{owner}/{name}/{commit}.tar.gz"
    if not key.startswith(config.snapshot_root()):
        raise FillError(500, "PLANE_PREFIX_MISMATCH", "key is outside the plane's snapshot prefix")
    return key


# ---------------------------------------------------------------------------
# Step 1: the registry
# ---------------------------------------------------------------------------

def resolve_entry(
    code_repos: Any,
    *,
    repo: Optional[str],
    project_id: Optional[str],
    load_project_entries: Callable[[str], List[Dict[str, Any]]],
    load_registry: Callable[[], Mapping[str, Mapping[str, Any]]],
) -> Dict[str, Any]:
    """Return the registry entry to read, or raise the refusal. Nothing is inherited (D-18)."""
    name = code_repos.normalize_repo(repo) if repo else None
    if repo and not name:
        raise FillError(400, "INVALID_INPUT", "repo must be 'owner/name'")
    if not name and not project_id:
        raise FillError(400, "INVALID_INPUT", "provide repo or project_id")

    if project_id:
        entries = load_project_entries(project_id)
        if name:
            match = [e for e in entries if e["repo"].lower() == name.lower()]
        else:
            match = [e for e in entries if e["read_class"] == "readable"]
            if len(match) != 1:
                raise FillError(
                    400,
                    "REPO_REQUIRED",
                    f"project '{project_id}' lists {len(match)} readable repos; name one with repo",
                )
        if not match:
            raise FillError(
                404,
                "REPO_NOT_REGISTERED",
                code_repos.unclassified_refusal(name or project_id)
                + f" Project '{project_id}' does not list it; a project reads only repos on its own record.",
            )
        entry = match[0]
    else:
        registry = load_registry()
        found = code_repos.lookup(registry, name)
        if not found:
            raise FillError(404, "REPO_NOT_REGISTERED", code_repos.unclassified_refusal(name))
        entry = found["entry"]

    if entry["read_class"] != "readable":
        raise FillError(403, "REPO_EXCLUDED", code_repos.excluded_refusal(entry["repo"]))
    return entry


# ---------------------------------------------------------------------------
# HTTP transport (injected in tests)
# ---------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401 - urllib hook
        return None


class UrllibTransport:
    """``request`` returns (status, headers, body_stream). A 3xx is returned, not followed,
    so the Authorization header never travels to the redirect target."""

    def __init__(self) -> None:
        self._opener = urllib.request.build_opener(_NoRedirect)

    def request(self, url: str, headers: Mapping[str, str], timeout: float) -> Tuple[int, Dict[str, str], Any]:
        req = urllib.request.Request(url, method="GET", headers=dict(headers))
        try:
            resp = self._opener.open(req, timeout=timeout)
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp
        except urllib.error.HTTPError as exc:
            return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, exc


# ---------------------------------------------------------------------------
# Steps 2 and 3
# ---------------------------------------------------------------------------

def _gh_headers(token: str, accept: str) -> Dict[str, str]:
    return {
        "Accept": accept,
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "enceladus-code-snapshot",
    }


def _read_small(stream: Any, limit: int = 4096) -> bytes:
    try:
        return stream.read(limit) or b""
    finally:
        try:
            stream.close()
        except Exception:  # noqa: BLE001
            pass


def resolve_commit(config: FillConfig, transport: Any, token: str, repo: str, ref: str) -> str:
    """The one GitHub call that turns a ref into a commit id (sha media type: the body is the id)."""
    if not _REF_RE.match(ref) or ".." in ref or ref.startswith(("/", "-")):
        raise FillError(400, "INVALID_INPUT", "ref is not a plain branch, tag or commit name")
    url = f"{config.api_base}/repos/{repo}/commits/{urllib.parse.quote(ref, safe='/')}"
    status, _hdrs, body = transport.request(url, _gh_headers(token, "application/vnd.github.sha"), 10)
    data = _read_small(body, 256)
    if status == 200:
        sha = data.decode("utf-8", "replace").strip().lower()
        if _SHA_RE.match(sha):
            return sha
        raise FillError(502, "UPSTREAM_GITHUB", "GitHub returned an unexpected commit body", upstream_status=status)
    if status in (404, 422):
        raise FillError(404, "REF_NOT_FOUND", f"ref '{ref}' was not found in {repo}")
    # A 403 here is reported as GitHub's status, not as an authorization defect (ENC-LSN-074).
    raise FillError(502, "UPSTREAM_GITHUB", f"GitHub answered {status} to the ref lookup", upstream_status=status)


def _exists(s3: Any, bucket: str, key: str) -> Optional[int]:
    """Size of the object at ``key``, or None when it is not there.

    The grant gives no s3:ListBucket on purpose, so a HEAD on a missing key answers 403, not 404.
    Both are a miss here. A 403 is logged by name, so a store that never hits is visible; a real
    denial then fails at the write, and the route reports that as SNAPSHOT_STORE_ERROR.
    """
    try:
        head = s3.head_object(Bucket=bucket, Key=key)
        return int(head.get("ContentLength", 0))
    except Exception as exc:  # noqa: BLE001 - botocore ClientError without importing botocore here
        code = str(getattr(exc, "response", {}).get("Error", {}).get("Code", ""))
        if code in ("404", "NoSuchKey", "NotFound"):
            return None
        if code in ("403", "AccessDenied", "Forbidden"):
            logger.warning("code_snapshot head_denied_treated_as_miss code=%s", code)
            return None
        raise


def _download_tarball(
    config: FillConfig,
    transport: Any,
    token: str,
    repo: str,
    commit: str,
    deadline: Optional[float],
) -> Tuple[str, int, str]:
    """Stream the tarball to a temp file. Returns (path, size, sha256). Caller deletes the file."""
    url = f"{config.api_base}/repos/{repo}/tarball/{commit}"
    status, hdrs, body = transport.request(url, _gh_headers(token, "application/vnd.github+json"), 15)
    if status in (301, 302, 303, 307, 308):
        _read_small(body)
        location = hdrs.get("location", "")
        parsed = urllib.parse.urlparse(location)
        host = (parsed.hostname or "").lower()
        if parsed.scheme != "https" or not (host == "github.com" or host.endswith(".github.com")):
            raise FillError(502, "UPSTREAM_GITHUB", "the tarball redirect did not point at a GitHub host")
        # The signed location needs no credential: it is fetched WITHOUT the Authorization header.
        status, hdrs, body = transport.request(
            location, {"User-Agent": "enceladus-code-snapshot", "Accept": "application/octet-stream"}, 25
        )
    if status != 200:
        _read_small(body)
        raise FillError(502, "UPSTREAM_GITHUB", f"GitHub answered {status} to the tarball fetch", upstream_status=status)

    declared = hdrs.get("content-length")
    if declared and declared.isdigit() and int(declared) > config.max_bytes:
        _read_small(body)
        raise FillError(413, "SNAPSHOT_TOO_LARGE", f"the tarball is {declared} bytes; the limit is {config.max_bytes}")

    digest = hashlib.sha256()
    total = 0
    fd, path = tempfile.mkstemp(prefix="snapshot-", suffix=".tar.gz", dir="/tmp")
    try:
        with os.fdopen(fd, "wb") as out:
            first = True
            while True:
                if deadline is not None and time.time() > deadline:
                    raise FillError(504, "FILL_TIMEOUT", "the tarball did not finish before the time bound")
                chunk = body.read(_CHUNK)
                if not chunk:
                    break
                if first:
                    if not chunk.startswith(_GZIP_MAGIC):
                        raise FillError(502, "UPSTREAM_GITHUB", "the tarball is not a gzip stream")
                    first = False
                total += len(chunk)
                if total > config.max_bytes:
                    raise FillError(413, "SNAPSHOT_TOO_LARGE", f"the tarball passed the limit of {config.max_bytes} bytes")
                digest.update(chunk)
                out.write(chunk)
        if total == 0:
            raise FillError(502, "UPSTREAM_GITHUB", "the tarball was empty")
        return path, total, digest.hexdigest()
    except BaseException:
        _unlink(path)
        raise
    finally:
        try:
            body.close()
        except Exception:  # noqa: BLE001
            pass


def _unlink(path: str) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass


@dataclass
class FillDeps:
    """Everything ``fill`` touches outside this module."""

    code_repos: Any
    load_project_entries: Callable[[str], List[Dict[str, Any]]]
    load_registry: Callable[[], Mapping[str, Mapping[str, Any]]]
    mint: Callable[[str], str]  # repo name (bare) -> token narrowed to contents read on it
    transport: Any
    s3: Any
    config: FillConfig
    clock: Callable[[], float] = field(default=time.time)


def fill(
    deps: FillDeps,
    *,
    repo: Optional[str] = None,
    project_id: Optional[str] = None,
    ref: Optional[str] = None,
    budget_seconds: Optional[float] = None,
) -> Dict[str, Any]:
    """Resolve, resolve-ref, fill-if-missing. Returns a body with no token in it."""
    deadline = (deps.clock() + budget_seconds) if budget_seconds else None

    entry = resolve_entry(
        deps.code_repos,
        repo=repo,
        project_id=project_id,
        load_project_entries=deps.load_project_entries,
        load_registry=deps.load_registry,
    )
    full_repo = entry["repo"]
    bare = full_repo.split("/", 1)[1]
    ref_used = ref or entry.get("default_ref") or "HEAD"

    token = deps.mint(bare)  # contents read on this one repo; used for the ref and the tarball
    commit = resolve_commit(deps.config, deps.transport, token, full_repo, ref_used)
    key = snapshot_key(deps.config, full_repo, commit)

    size = _exists(deps.s3, deps.config.bucket, key)
    if size is not None:
        logger.info("code_snapshot hit repo=%s commit=%s bytes=%d", full_repo, commit, size)
        return _body(full_repo, ref_used, commit, deps.config.bucket, key, size, filled=False)

    path, size, sha256 = _download_tarball(deps.config, deps.transport, token, full_repo, commit, deadline)
    try:
        deps.s3.upload_file(
            path,
            deps.config.bucket,
            key,
            ExtraArgs={
                "ContentType": "application/gzip",
                "Metadata": {"repo": full_repo, "commit": commit, "sha256": sha256},
            },
        )
    finally:
        _unlink(path)
    logger.info("code_snapshot filled repo=%s commit=%s bytes=%d", full_repo, commit, size)
    return _body(full_repo, ref_used, commit, deps.config.bucket, key, size, filled=True)


def _body(repo: str, ref: str, commit: str, bucket: str, key: str, size: int, *, filled: bool) -> Dict[str, Any]:
    return {
        "success": True,
        "repo": repo,
        "ref": ref,
        "commit": commit,
        "snapshot": {"bucket": bucket, "key": key, "bytes": size, "filled": filled},
    }


def error_body(exc: FillError) -> Dict[str, Any]:
    out = {"code": exc.code, "message": exc.message}
    out.update({k: v for k, v in exc.details.items() if isinstance(v, (str, int, bool))})
    return out


def handle(
    body: Optional[Mapping[str, Any]],
    claims: Optional[Mapping[str, Any]],
    *,
    mint: Callable[[List[str], Dict[str, str]], str],
    env: Mapping[str, str],
    ddb: Any = None,
    s3: Any = None,
    transport: Any = None,
    code_repos: Any = None,
    budget_seconds: Optional[float] = None,
) -> Tuple[int, Dict[str, Any]]:
    """POST /api/v1/github/code/snapshot. Returns (status, body); the caller wraps it.

    Body: ``{"repo": "owner/name"?, "project_id": "..."?, "ref": "..."?}``. Internal-key callers
    only: a fill spends GitHub calls and storage, and its callers are the read functions.
    """
    if (claims or {}).get("auth_mode") != "internal-key":
        return 403, {"success": False, "error": {"code": "PERMISSION_DENIED", "message": "the snapshot fill is for internal callers"}}
    if not isinstance(body, Mapping):
        return 400, {"success": False, "error": {"code": "INVALID_INPUT", "message": "body must be a JSON object"}}
    unknown = sorted(set(body) - {"repo", "project_id", "ref"})
    if unknown:
        return 400, {"success": False, "error": {"code": "INVALID_INPUT", "message": f"unknown field '{unknown[0]}'"}}
    for name in ("repo", "project_id", "ref"):
        if body.get(name) is not None and not isinstance(body.get(name), str):
            return 400, {"success": False, "error": {"code": "INVALID_INPUT", "message": f"{name} must be a string"}}

    try:
        if code_repos is None:
            try:
                import code_repos as _cr  # vendored to the function root by .build_extras (one form, with lambda_function)
            except ImportError:  # source tree and tests
                from enceladus_shared import code_repos as _cr

            code_repos = _cr
        config = config_from_env(env)
        table = projects_table_name(env)
        if ddb is None or s3 is None:
            import boto3  # lazy: keeps the module importable without AWS

            ddb = ddb or boto3.client("dynamodb", region_name=env.get("DYNAMODB_REGION", "us-west-2"))
            s3 = s3 or boto3.client("s3")
        deps = FillDeps(
            code_repos=code_repos,
            load_project_entries=lambda pid: code_repos.load_project_entries(ddb, table, pid),
            load_registry=lambda: code_repos.load_registry(ddb, table),
            mint=lambda bare: mint([bare], {"contents": "read"}),
            transport=transport or UrllibTransport(),
            s3=s3,
            config=config,
        )
        result = fill(
            deps,
            repo=(body.get("repo") or None),
            project_id=(body.get("project_id") or None),
            ref=(body.get("ref") or None),
            budget_seconds=budget_seconds,
        )
        return 200, result
    except FillError as exc:
        return exc.status, {"success": False, "error": error_body(exc)}
    except Exception as exc:  # noqa: BLE001 - never leak internals or a token into the response
        logger.error("code_snapshot failed: %s", type(exc).__name__)
        return 500, {"success": False, "error": {"code": "SNAPSHOT_STORE_ERROR", "message": "the snapshot could not be read or stored"}}


__all__ = [
    "handle",
    "FillConfig",
    "FillDeps",
    "FillError",
    "UrllibTransport",
    "config_from_env",
    "error_body",
    "fill",
    "projects_table_name",
    "resolve_commit",
    "resolve_entry",
    "snapshot_key",
]
