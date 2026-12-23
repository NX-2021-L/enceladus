"""enceladus-code-read -- answers code.get, code.search and code.tree from a stored snapshot.

ENC-TSK-T64-0D (ENC-PLN-109 wave W1, BRD DOC-DAA271DB76AF section 5.3, ruling A-3).

THE CONTRACT (W1-E builds against this)
---------------------------------------
This function is invoked DIRECTLY through ``lambda:Invoke``. It has no HTTP route, no API
Gateway entry, no key and no authorizer. Only the MCP server's role may invoke it (the
resource policy in 02-compute.yaml, ``CodeReadInvokeByMcp``).

The caller does, in order:

1. Calls the snapshot fill route (github_integration, W1-C) with the internal key. The fill
   does ALL registry work: it resolves the repo from the registry, refuses an unclassified
   (404 REPO_NOT_REGISTERED) or excluded (403 REPO_EXCLUDED) repo before any GitHub call,
   resolves the ref to a commit (404 REF_NOT_FOUND, 502 UPSTREAM_GITHUB), and stores the
   commit's tarball when none exists. It returns repo, ref and commit. An excluded repo is
   refused there, so this function is never called for one.
2. Invokes this function with the event below. Event, JSON object, nothing else::

       {"action": "get" | "search" | "tree",
        "repo":   "owner/name",            # as the fill returned it
        "ref":    "<ref>",                 # as the fill returned it; echoed, never used to find anything
        "commit": "<40 lowercase hex>",    # as the fill returned it
        "args":   {...}}                   # the operation's own arguments, see below

   get args:    path, line_start?, line_end?        (at most 400 lines or 64 KB a call)
   search args: pattern, regex? (default false), path_glob?, context_lines? (0 to 5),
                max_results? (default 50, cap 200)
   tree args:   path?, depth? (cap 4)

The function returns one JSON object, always. ``status`` is the HTTP-style status (200 or an
error); ``success`` is true on 200. On success it carries ``repo``, ``ref``, ``commit`` and the
operation's result. On a refusal it carries ``error: {code, message, ...}``. Codes it returns:
INVALID_INPUT 400, PATH_NOT_FOUND 404, SNAPSHOT_NOT_FOUND 404, LINK_NOT_READABLE 422 (code.get or code.tree on a skipped link), RANGE_TOO_LARGE 413,
SNAPSHOT_TOO_LARGE 413, BINARY_FILE 415 (type and size only), PATTERN_INVALID 422,
SNAPSHOT_REJECTED 422 (an unsafe archive), SEARCH_TIMEOUT 504 (the matches found so far are
returned with ``truncated: true``). The four codes of the fill (REPO_NOT_REGISTERED,
REPO_EXCLUDED, REF_NOT_FOUND, UPSTREAM_GITHUB) are the caller's to surface from step 1.

Links in the archive are skipped, never written and never followed: a success carries
``links_skipped`` (the count) when it is not zero, and ``code.tree`` lists each as type "link".

What this function never does: it builds the S3 key itself, from ``repo`` and a 40-hex
``commit`` under its own plane prefix, never from a key it is handed; it refuses anything
malformed; it never reaches GitHub, DynamoDB or another function; it holds no key. Its role is
``s3:GetObject`` on the plane's code-snapshots prefix and its own logs. The search subprocess
starts with an empty environment (no AWS value at all).

Environment: S3_BUCKET, S3_ENV_PREFIX ("" prod, "gamma/" gamma), S3_REGION,
SEARCH_TIME_BOUND_SECONDS (default 8).
"""

from __future__ import annotations

import json
import logging
import os
import re
import signal
import subprocess
import sys
import threading
import time
from queue import Empty, Queue
from typing import Any, Dict, List, Mapping, Optional

import reads
import snapshot
from reads import ReadError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

KNOWN_FUNCTIONS = ("enceladus-code-read", "enceladus-code-read-gamma")
ACTIONS = ("get", "search", "tree")
SNAPSHOT_SEGMENT = "code-snapshots"
CACHE_BASE = "/tmp/code-read"
WORKER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "search_worker.py")
SEARCH_TIME_BOUND_DEFAULT = 8.0
RESERVE_SECONDS = 3.0  # left in the invoke for the response
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_EVENT_FIELDS = {"action", "repo", "ref", "commit", "args"}
_REF_RE = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")
_ALLOWED = {
    "get": {"path", "line_start", "line_end"},
    "search": {"pattern", "regex", "path_glob", "context_lines", "max_results"},
    "tree": {"path", "depth"},
}

_cache = snapshot.WarmCache(CACHE_BASE)
_s3 = None


# ---------------------------------------------------------------------------- plane and config


def plane_prefix(env: Mapping[str, str], function_name: str = "") -> str:
    """The plane's S3 prefix, derived from the function name; fails closed on a name it does not know."""
    name = function_name or env.get("AWS_LAMBDA_FUNCTION_NAME", "")
    if name not in KNOWN_FUNCTIONS:
        raise ReadError(500, "PLANE_UNKNOWN", "the plane of this function is not known")
    is_gamma = name.endswith("-gamma")
    configured = env.get("S3_ENV_PREFIX")
    prefix = configured if configured is not None else ("gamma/" if is_gamma else "")
    if is_gamma != prefix.startswith("gamma/"):
        raise ReadError(500, "PLANE_PREFIX_MISMATCH", "the snapshot prefix does not match this function's plane")
    return prefix


def snapshot_key(prefix: str, repo: str, commit: str) -> str:
    owner, _, name = repo.partition("/")
    for part in (owner, name):
        if not part or part in (".", "..") or not _NAME_RE.match(part):
            raise ReadError(400, "INVALID_INPUT", "repo must be a plain owner/name")
    if not _SHA_RE.match(commit):
        raise ReadError(400, "INVALID_INPUT", "commit must be 40 lowercase hex characters")
    return f"{prefix}{SNAPSHOT_SEGMENT}/{owner}/{name}/{commit}.tar.gz"


def _s3_client(env: Mapping[str, str]) -> Any:
    global _s3
    if _s3 is None:
        import boto3  # lazy: the module imports with no AWS present

        _s3 = boto3.client("s3", region_name=env.get("S3_REGION") or "us-west-1")
    return _s3


def fetch_snapshot(env: Mapping[str, str], key: str, dest: str, s3: Any = None) -> int:
    """Stream the one snapshot object to ``dest``, bounded. A missing or unreadable object is SNAPSHOT_MISSING."""
    bucket = env.get("S3_BUCKET") or "jreese-net"
    client = s3 or _s3_client(env)
    try:
        obj = client.get_object(Bucket=bucket, Key=key)
    except Exception as exc:  # noqa: BLE001 - botocore ClientError and friends; no key or bucket detail leaves
        logger.error("code_read snapshot get failed: %s", type(exc).__name__)
        raise ReadError(404, "SNAPSHOT_NOT_FOUND", "no snapshot is stored for this repo and commit; call the snapshot fill first, then read")
    declared = int(obj.get("ContentLength") or 0)
    if declared > snapshot.MAX_ARCHIVE_BYTES:
        raise ReadError(413, "SNAPSHOT_TOO_LARGE", f"the snapshot is {declared} bytes; the limit is {snapshot.MAX_ARCHIVE_BYTES}")
    written = 0
    with open(dest, "wb") as out:
        body = obj["Body"]
        while True:
            chunk = body.read(1024 * 256)
            if not chunk:
                break
            written += len(chunk)
            if written > snapshot.MAX_ARCHIVE_BYTES:
                raise ReadError(413, "SNAPSHOT_TOO_LARGE", f"the snapshot passed {snapshot.MAX_ARCHIVE_BYTES} bytes")
            out.write(chunk)
    return written


def open_tree(env: Mapping[str, str], key: str, s3: Any = None) -> str:
    try:
        return _cache.ensure(key, lambda dest: fetch_snapshot(env, key, dest, s3))
    except snapshot.SnapshotRejected as exc:
        logger.error("code_read snapshot rejected reason=%s", exc.reason)
        raise ReadError(422, "SNAPSHOT_REJECTED", f"the snapshot was refused: {exc.message}", reason=exc.reason, member=exc.member)


# ---------------------------------------------------------------------------- search


def run_search(root: str, request: Dict[str, Any], time_bound: float, python: str = "") -> Dict[str, Any]:
    """Run the worker with an empty environment and kill it when ``time_bound`` seconds pass.

    Returns {matches, count, count_exact, files, timed_out}; on a timeout the matches that
    already arrived are kept.
    """
    payload = dict(request, root=root)
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8"}

    def limits() -> None:  # runs in the child before exec
        try:
            import resource

            resource.setrlimit(resource.RLIMIT_CPU, (int(time_bound) + 2, int(time_bound) + 3))
        except Exception:  # noqa: BLE001
            pass

    proc = subprocess.Popen(
        [python or sys.executable, WORKER], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        env=env, cwd=os.path.dirname(WORKER), start_new_session=True, preexec_fn=limits,
    )
    q: "Queue[Optional[bytes]]" = Queue()

    def pump() -> None:
        for line in iter(proc.stdout.readline, b""):
            q.put(line)
        q.put(None)

    threading.Thread(target=pump, daemon=True).start()
    try:
        proc.stdin.write(json.dumps(payload).encode("utf-8"))
        proc.stdin.close()
    except OSError:
        pass
    deadline = time.monotonic() + time_bound
    matches: List[Dict[str, Any]] = []
    count = files = 0
    count_exact = True
    finished = timed_out = False
    pattern_invalid = False
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            timed_out = True
            break
        try:
            line = q.get(timeout=min(remaining, 0.25))
        except Empty:
            continue
        if line is None:
            break
        try:
            msg = json.loads(line.decode("utf-8"))
        except ValueError:
            continue
        if "m" in msg:
            matches.append(msg["m"])
        elif "p" in msg:
            count, files = int(msg["p"]), int(msg.get("f", files))
        elif msg.get("done"):
            count, files, count_exact, finished = int(msg["count"]), int(msg["files"]), bool(msg["count_exact"]), True
        elif msg.get("error") == "pattern_invalid":
            pattern_invalid = True
    if timed_out or proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        proc.kill()
    if pattern_invalid:
        raise ReadError(422, "PATTERN_INVALID", "the pattern is not a valid regular expression")
    count = max(count, len(matches))
    return {"matches": matches, "count": count, "count_exact": bool(count_exact and finished),
            "files": files, "timed_out": timed_out or not finished}


# ---------------------------------------------------------------------------- the handler


def _error(exc: ReadError) -> Dict[str, Any]:
    err = {"code": exc.code, "message": exc.message}
    err.update({k: v for k, v in exc.details.items() if isinstance(v, (str, int, bool))})
    return {"status": exc.status, "success": False, "error": err}


def handle(event: Any, *, env: Mapping[str, str], s3: Any = None, remaining_seconds: float = 25.0) -> Dict[str, Any]:
    """The whole read. Returns the response object; every refusal is a ReadError turned into the error body."""
    started = time.monotonic()
    action = ""
    try:
        if not isinstance(event, dict):
            raise ReadError(400, "INVALID_INPUT", "the event must be a JSON object")
        if "requestContext" in event or "httpMethod" in event or "rawPath" in event:
            raise ReadError(403, "PERMISSION_DENIED", "this function is invoked directly, not over HTTP")
        unknown = sorted(set(event) - _EVENT_FIELDS)
        if unknown:
            raise ReadError(400, "INVALID_INPUT", f"unknown field '{unknown[0]}'")
        action = event.get("action")
        if action not in ACTIONS:
            raise ReadError(400, "INVALID_INPUT", "action must be get, search or tree")
        args = event.get("args") if event.get("args") is not None else {}
        if not isinstance(args, dict):
            raise ReadError(400, "INVALID_INPUT", "args must be an object")
        bad = sorted(set(args) - _ALLOWED[action])
        if bad:
            raise ReadError(400, "INVALID_INPUT", f"unknown argument '{bad[0]}' for code.{action}")
        repo, ref, commit = event.get("repo"), event.get("ref"), event.get("commit")
        if not isinstance(repo, str) or not isinstance(commit, str):
            raise ReadError(400, "INVALID_INPUT", "repo and commit are required strings")
        if not isinstance(ref, str) or not _REF_RE.match(ref):
            raise ReadError(400, "INVALID_INPUT", "ref is required and must be a plain branch, tag or commit name")
        prefix = plane_prefix(env)
        key = snapshot_key(prefix, repo, commit)  # validates repo and commit
        # Everything that can be checked without the snapshot is checked before the object is fetched.
        search_request = reads.validate_search(args) if action == "search" else None
        if action in ("get", "tree"):
            reads.normalize_rel_path(args.get("path"))

        head = {"repo": repo, "ref": ref, "commit": commit}
        root = open_tree(env, key, s3)
        skipped = snapshot.load_links(root)
        if skipped["links_skipped"]:
            head["links_skipped"] = skipped["links_skipped"]
        if action == "tree":
            result = reads.tree(root, args, skipped["paths"])
        elif action == "get":
            result = reads.get_file(root, args, skipped["paths"])
        else:
            bound = float(env.get("SEARCH_TIME_BOUND_SECONDS") or SEARCH_TIME_BOUND_DEFAULT)
            bound = max(1.0, min(bound, remaining_seconds - (time.monotonic() - started) - RESERVE_SECONDS))
            found = run_search(root, search_request, bound)
            if found["timed_out"]:
                logger.info("code_read action=search refused=SEARCH_TIMEOUT")
                return dict(head, status=504, success=False, matches=found["matches"], count=found["count"], count_exact=False,
                            count_bound=reads.SEARCH_COUNT_BOUND, files_scanned=found["files"], truncated=True,
                            error={"code": "SEARCH_TIMEOUT", "time_bound_seconds": int(bound),
                                   "message": f"the search passed its {bound:g} second bound; the matches found so far are returned"})
            result = {"matches": found["matches"], "count": found["count"], "count_exact": found["count_exact"],
                      "count_bound": reads.SEARCH_COUNT_BOUND, "files_scanned": found["files"],
                      "truncated": bool(found["count"] > len(found["matches"]) or not found["count_exact"])}
        logger.info("code_read action=%s repo=%s commit=%s ms=%d", action, repo, commit, int((time.monotonic() - started) * 1000))
        return dict(head, status=200, success=True, **result)
    except ReadError as exc:
        logger.info("code_read action=%s refused=%s", action, exc.code)
        return _error(exc)
    except Exception as exc:  # noqa: BLE001 - never leak internals into the response
        logger.error("code_read failed: %s", type(exc).__name__)
        return {"status": 500, "success": False, "error": {"code": "CODE_READ_ERROR", "message": "the read failed"}}


def lambda_handler(event: Any, context: Any = None) -> Dict[str, Any]:
    remaining = 25.0
    if context is not None and hasattr(context, "get_remaining_time_in_millis"):
        remaining = context.get_remaining_time_in_millis() / 1000.0
    return handle(event, env=os.environ, remaining_seconds=remaining)
