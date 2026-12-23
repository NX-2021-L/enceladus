"""The MCP side of the code read surface (ENC-TSK-T64-0E, BRD DOC-DAA271DB76AF sections 5.3 and 5.8).

Four read actions under the search tool: ``code.repos``, ``code.tree``, ``code.get`` and
``code.search``. The flow for the last three:

1. POST the github_integration snapshot route with the internal key the server already holds.
   It resolves the repo from the registry, resolves the ref to a commit, and fills the snapshot
   if it is missing. It answers repo, ref, commit and a snapshot location.
2. Invoke the read function (``enceladus-code-read``, ``-gamma`` on gamma) with
   ``{"action", "repo", "ref", "commit", "args"}``.

The snapshot location is for the read function only: this module never copies it into a
response, and every response is scrubbed of token-shaped text before it leaves (T-5).

Time: the MCP function has 30 s. The snapshot call is bounded, and a first fill that does not
finish in the bound is answered with a retryable SNAPSHOT_PREPARING, so the second call finds the
snapshot in the cache. Each refusal names the rule it comes from and whose step is next.

Nothing here imports boto3 or makes a network call at import time. The three collaborators
(snapshot call, read-function invoke, registry read) are passed in, so the tests run with no
network and no credential.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

CODE_ACTIONS: Tuple[str, ...] = ("code.repos", "code.tree", "code.get", "code.search")

# Time. enceladus-mcp-code has a 30 s timeout (BRD: first fill can take most of it).
TOTAL_BUDGET_SECONDS = 27.0
SNAPSHOT_TIMEOUT_SECONDS = 17.0
# After the fill, the read function unpacks the snapshot and, for a search, runs up to 8 s of search
# (its own bound) before it answers; the rest is margin for the answer to travel.
MIN_READ_SECONDS = 6.0
MIN_SEARCH_READ_SECONDS = 12.0

# code.repos reads the registry and the installation list together; the whole call stays under this.
REPOS_DEADLINE_SECONDS = 24.0

# The argument names each action accepts. An argument outside this list is refused before any call is
# spent: dropping it silently once made code.get answer from line 1 when asked for start_line (ENC-ISS-940).
ACCEPTED_ARGS: Dict[str, Tuple[str, ...]] = {
    "code.repos": (),
    "code.tree": ("repo", "project_id", "ref", "path", "depth"),
    "code.get": ("repo", "project_id", "ref", "path", "line_start", "line_end"),
    "code.search": ("repo", "project_id", "ref", "pattern", "regex", "path_glob", "context_lines", "max_results"),
    # The pull request desk reads (ENC-TSK-T65-0B): same rule, same list.
    "github.pr.status": ("repo", "number", "include_body"),
    "github.pr.list": ("repo",),
    "github.ci.failure": ("repo", "number", "run_id"),
    "github.deploy.status": ("repo", "ref"),
    # The Actions run reads (ENC-TSK-T66-0R).
    "github.run.jobs": ("repo", "run_id", "job_id", "log_tail"),
    "github.run.list": ("repo", "ref", "head_sha", "workflow"),
    # The Lambda deploy evidence (ENC-TSK-T66-0P).
    "github.deploy.lambda": ("repo", "job_id", "function_name"),
}
# A name a caller is likely to try. It is a hint in the refusal, never an alias: the call is still refused.
NEAR_MISSES: Dict[str, str] = {
    "start_line": "line_start",
    "end_line": "line_end",
    "startline": "line_start",
    "endline": "line_end",
    "line_from": "line_start",
    "line_to": "line_end",
    "query": "pattern",
    "glob": "path_glob",
    "limit": "max_results",
    "context": "context_lines",
    "branch": "ref",
    "directory": "path",
    "file": "path",
    "file_path": "path",
    "pr": "number",
    "pr_number": "number",
    "pull_request": "number",
    "pull_number": "number",
    "run": "run_id",
    "runid": "run_id",
    "repository": "repo",
    "tag": "ref",
    "job": "job_id",
    "jobid": "job_id",
    "sha": "head_sha",
    "commit": "head_sha",
    "commit_sha": "head_sha",
    "headsha": "head_sha",
    "workflow_file": "workflow",
    "workflow_name": "workflow",
}

# The next step a session is told when a document or map search finds nothing about code (ENC-TSK-T64-0K).
# Additive text on responses that already exist; it names only actions that are live.
CODE_NEXT_STEP = (
    "To read or search source code, call the search tool with action code.search "
    "(arguments: repo or project_id, and pattern); code.repos lists the repos."
)

MAX_GET_LINES = 400
MAX_TREE_DEPTH = 4
DEFAULT_MAX_RESULTS = 50
MAX_RESULTS_CAP = 200
MAX_CONTEXT_LINES = 5

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
_REF_RE = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")
_PROJECT_RE = re.compile(r"^[a-z0-9_-]{1,64}$")

# Keys that describe where a snapshot lives. They never reach a client.
_FORBIDDEN_KEYS = frozenset(
    {"snapshot", "bucket", "key", "s3_key", "s3_uri", "location", "token", "authorization", "credentials"}
)
_TOKEN_PATTERNS = (
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)
REDACTED = "[redacted-token]"


class CodeReadError(Exception):
    """A refusal or failure, already shaped for the client."""

    def __init__(self, status: int, code: str, message: str, *, retryable: bool = False, **details: Any):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.retryable = retryable
        self.details = details


class SnapshotTimeout(Exception):
    """The snapshot call did not answer within its bound (the fill may still be running)."""


class ReadUnavailable(Exception):
    """The read function could not be invoked (not deployed, not permitted, not reachable)."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


# ---------------------------------------------------------------------------
# Refusals: each names the rule it comes from and whose step is next.
# ---------------------------------------------------------------------------

_RULE_8 = "GitHub rule 8 (agents.md section github, rule-block v1): a repo io has marked excluded is not read by any route."
_RULE_9 = "GitHub rule 9: a refusal is reported, not routed around; do not retry in a loop."
_RULE_3 = "GitHub rule 3: a failed read is reported with its action and error, never replaced by memory."
_RULE_2 = "GitHub rule 2: a session never asks for, prints or stores a token; reads go through this connector only."

# code -> (rule, next-step owner, next step)
_REFUSALS: Dict[str, Tuple[str, str, str]] = {
    "REPO_NOT_REGISTERED": (
        "Repo registry (BRD 5.2): a repo no project lists is unclassified and fails closed.",
        "io",
        "io marks the repo readable or excluded on its project record. Run code.repos to see every state; "
        "report this repo as unclassified and stop.",
    ),
    "REPO_EXCLUDED": (
        _RULE_8,
        "io",
        "Only io can change the mark. Do not read the repo another way; say that io excluded it.",
    ),
    "REPO_REQUIRED": (
        "Repo registry (BRD 5.2): nothing is inherited from a parent or child project.",
        "caller",
        "Name one repo as owner/name; code.repos lists the readable ones.",
    ),
    "INVALID_INPUT": (
        _RULE_3,
        "caller",
        "Fix the arguments named in the message and call again.",
    ),
    "UNKNOWN_ARGUMENT": (
        "Code read surface (BRD 5.3): an argument the action does not know is refused, never dropped, so a "
        "session never reads the wrong lines without knowing it.",
        "caller",
        "Call again with only the accepted argument names listed in this message.",
    ),
    "REF_NOT_FOUND": (
        _RULE_3,
        "caller",
        "Name an existing branch, tag or commit, or omit ref to use the repo's default read ref.",
    ),
    "PATH_NOT_FOUND": (
        _RULE_3,
        "caller",
        "List the parent directory with code.tree, then ask for a path that exists at this commit.",
    ),
    "BINARY_FILE": (
        "Code read surface (BRD 5.3): binary files return type and size only.",
        "caller",
        "Ask for a text file, or describe the file from its type and size.",
    ),
    "RANGE_TOO_LARGE": (
        "Code read surface (BRD 5.3): at most 400 lines or 64 KB a call.",
        "caller",
        "Ask for a smaller line range and page through the file.",
    ),
    "PATTERN_INVALID": (
        "Code read surface (BRD 5.3): patterns are literal unless regex is true.",
        "caller",
        "Fix the pattern, or search literally.",
    ),
    "SEARCH_TIMEOUT": (
        "Code read surface (BRD 5.3): a search has a time bound.",
        "caller",
        "Narrow path_glob or the pattern and search again.",
    ),
    "SNAPSHOT_PREPARING": (
        "Code read surface (BRD 5.3): the first read of a commit fills its snapshot.",
        "caller",
        "Call the same action again in a few seconds; the second call finds the snapshot ready.",
    ),
    "FILL_TIMEOUT": (
        _RULE_9,
        "caller",
        "Call once more. If it repeats, report it: preparing that repo is taking longer than the time bound "
        "and the next step is the platform's.",
    ),
    "SNAPSHOT_NOT_FOUND": (
        "Code read surface (BRD 5.3): a read needs the snapshot of its commit, which the fill stores first.",
        "caller",
        "Call the same action again in a few seconds; the first call filled the snapshot a moment ago.",
    ),
    "SNAPSHOT_REJECTED": (
        _RULE_9,
        "platform",
        "Report it. The stored archive was refused as unsafe; do not read the code another way.",
    ),
    "LINK_NOT_READABLE": (
        "Code read surface (BRD 5.3): links in an archive are listed, never followed.",
        "caller",
        "Ask for the file the link points to by its own path, or describe the link from code.tree.",
    ),
    "PLANE_UNKNOWN": (
        _RULE_9,
        "platform",
        "Report it. The read function does not recognise its own plane; do not read the code another way.",
    ),
    "PLANE_PREFIX_MISMATCH": (
        _RULE_9,
        "platform",
        "Report it. The read function's snapshot prefix does not match its plane; do not read the code another way.",
    ),
    "SNAPSHOT_TOO_LARGE": (
        _RULE_9,
        "platform",
        "Report it. The repo is larger than the snapshot limit; raising the limit is a platform change.",
    ),
    "UPSTREAM_GITHUB": (
        _RULE_9,
        "caller",
        "Report the status. Read githubstatus.com before calling a 403 an authorization defect, then try once "
        "more later.",
    ),
    "SNAPSHOT_STORE_ERROR": (
        _RULE_9,
        "platform",
        "Report it; the snapshot store could not be read or written. Do not read the code another way.",
    ),
    "PERMISSION_DENIED": (
        _RULE_2,
        "platform",
        "Report it. A credential or resource policy between this server and the snapshot route or the read "
        "function was refused; that is the platform's step, not the session's.",
    ),
    "NOT_FOUND": (
        _RULE_3,
        "caller",
        "Check the number or run id (github.pr.list lists the open pull requests) and ask again; do not describe a "
        "pull request or run that was not found.",
    ),
    "LOG_NOT_AVAILABLE": (
        _RULE_3,
        "caller",
        "The log of that job is gone or has expired; the failing job and step names are still the answer. "
        "Say that no log was available.",
    ),
    "DESK_READ_ERROR": (
        _RULE_9,
        "platform",
        "Report it. The desk read could not be completed; do not read the pull request another way.",
    ),
    "READ_UNAVAILABLE": (
        _RULE_9,
        "platform",
        "Report it. The read function could not be reached from this plane. Do not read the code another way.",
    ),
    "READ_TIMEOUT": (
        _RULE_9,
        "caller",
        "Call again; if it repeats, narrow the request and report it.",
    ),
    # ENC-TSK-T66-0U: every code the Lambda deploy read (desk_lambda.py) and the run reads can raise, so that none of them
    # reaches the agent as INTERNAL_ERROR. test_desk_error_codes_t66_0u.py lists every code in the modules and checks it is here.
    "FUNCTION_NOT_IN_DEPLOY": (
        _RULE_3,
        "caller",
        "The job log has no deploy line for that function. The job may be the wrong one: the deploy job of a Gen2 run has a name "
        "that starts with \"Deploy\"; github.run.list {repo, head_sha: the merge commit} finds the run and github.run.jobs {repo, run_id} "
        "lists its jobs. Check function_name is the full name. If the function was not part of that deploy, say so; do not guess a version.",
    ),
    "JOB_NOT_GREEN": (
        _RULE_3,
        "caller",
        "The job is not finished and successful. Read it again with github.run.jobs when it has completed; a failed job is not evidence.",
    ),
    "JOB_NOT_FINISHED": (
        _RULE_3,
        "caller",
        "A log tail is read from a finished job. Read it again with github.run.jobs when the job has completed.",
    ),
    "NO_LAMBDA_SOURCE": (
        _RULE_3,
        "caller",
        "That job is not a run of the Gen2 Lambda deploy workflow (.github/workflows/_deploy.yml). github.run.list {repo, head_sha: the merge "
        "commit} finds the deploy run; its job whose name starts with \"Deploy\" is the source.",
    ),
    "BRANCH_NOT_ALLOWED": (
        _RULE_3,
        "caller",
        "Only a run on the repo's working branch or its production branch counts as a source of deploy evidence. Use the deploy run of the merge commit.",
    ),
    "RUN_FROM_A_FORK": (
        _RULE_3,
        "caller",
        "A run from a fork is never a source of deploy evidence. Use the deploy run of the merge commit.",
    ),
    "RUN_EVENT_NOT_ALLOWED": (
        _RULE_3,
        "caller",
        "Only a run started by a push or a dispatch of the deploy workflow counts. Use the deploy run of the merge commit.",
    ),
    "AMBIGUOUS_VERSION": (
        _RULE_9,
        "platform",
        "The job printed more than one version line for that function, so none is returned. Report it; do not choose one.",
    ),
    "NO_VERSION_IN_LOG": (
        _RULE_3,
        "caller",
        "That deploy went through CodeDeploy, whose log line prints no version. Nothing is guessed. A task in that position uses the "
        "github_pr_deploy arc, with the job object from github.run.jobs as its deploy evidence.",
    ),
    "NO_TIMESTAMP_IN_LOG": (
        _RULE_9,
        "platform",
        "The log printed the version with no time. Report it; do not supply a time yourself.",
    ),
    "LOG_READ_INCOMPLETE": (
        _RULE_9,
        "platform",
        "The job log is larger than the desk reads, so the version cannot be proved from a part of it. Report it.",
    ),
    "CONTENT_WITHHELD": (
        _RULE_8,
        "io",
        "This repo keeps the desk but not log reads, and this read comes from a job log. Say that it is withheld; do not read it another way.",
    ),
    "INTERNAL_ERROR": (
        _RULE_9,
        "platform",
        "Report the code and message.",
    ),
}

_RETRYABLE = {"SNAPSHOT_PREPARING", "SNAPSHOT_NOT_FOUND", "FILL_TIMEOUT", "READ_TIMEOUT", "SEARCH_TIMEOUT"}


def refusal(status: int, code: str, message: str, **details: Any) -> CodeReadError:
    """Shape a refusal: the message gains the rule and the next step; details carry them as fields."""
    rule, owner, step = _REFUSALS.get(code, _REFUSALS["INTERNAL_ERROR"])
    text = f"{message} Rule: {rule} Next step ({owner}): {step}"
    return CodeReadError(
        status,
        code,
        text,
        retryable=code in _RETRYABLE,
        rule=rule,
        next_step_owner=owner,
        next_step=step,
        **details,
    )


def error_payload(exc: CodeReadError) -> Dict[str, Any]:
    details = {k: v for k, v in exc.details.items() if isinstance(v, (str, int, bool, float))}
    return {
        "success": False,
        "error": {
            "code": exc.code,
            "status": exc.status,
            "message": exc.message,
            "retryable": exc.retryable,
            "details": details,
        },
    }


# ---------------------------------------------------------------------------
# Scrubbing (T-5, second half): no response carries a token or a snapshot location.
# ---------------------------------------------------------------------------

def scrub(value: Any, counter: Optional[List[int]] = None, *, top: bool = True) -> Any:
    """Drop snapshot-location keys at any depth and redact token-shaped text. Returns a new value."""
    count = counter if counter is not None else [0]
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for k, v in value.items():
            if str(k).lower() in _FORBIDDEN_KEYS:
                continue
            out[k] = scrub(v, count, top=False)
        if top and counter is None and count[0]:
            out["redacted_token_matches"] = count[0]
        return out
    if isinstance(value, list):
        return [scrub(v, count, top=False) for v in value]
    if isinstance(value, str):
        text = value
        for pattern in _TOKEN_PATTERNS:
            text, n = pattern.subn(REDACTED, text)
            count[0] += n
        return text
    return value


# ---------------------------------------------------------------------------
# Argument checks (before any call: nothing is spent on a bad request)
# ---------------------------------------------------------------------------

def _opt_str(args: Mapping[str, Any], name: str) -> Optional[str]:
    value = args.get(name)
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise refusal(400, "INVALID_INPUT", f"{name} must be a string.")
    return value.strip()


def _opt_int(args: Mapping[str, Any], name: str, default: Optional[int], low: int, high: Optional[int] = None) -> Optional[int]:
    value = args.get(name)
    if value is None or value == "":
        return default
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise refusal(400, "INVALID_INPUT", f"{name} must be an integer.")
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise refusal(400, "INVALID_INPUT", f"{name} must be an integer.") from None
    if number < low:
        raise refusal(400, "INVALID_INPUT", f"{name} must be at least {low}.")
    if high is not None and number > high:
        raise refusal(400, "INVALID_INPUT", f"{name} is at most {high}.")
    return number


def _target(args: Mapping[str, Any]) -> Dict[str, str]:
    repo = _opt_str(args, "repo")
    project_id = _opt_str(args, "project_id")
    ref = _opt_str(args, "ref")
    if repo and not _REPO_RE.match(repo):
        raise refusal(400, "INVALID_INPUT", "repo must be 'owner/name'.")
    if project_id and not _PROJECT_RE.match(project_id):
        raise refusal(400, "INVALID_INPUT", "project_id is not a plain project id.")
    if ref and (not _REF_RE.match(ref) or ".." in ref or ref.startswith(("/", "-"))):
        raise refusal(400, "INVALID_INPUT", "ref is not a plain branch, tag or commit name.")
    if not repo and not project_id:
        raise refusal(400, "INVALID_INPUT", "provide repo (owner/name) or project_id.")
    body: Dict[str, str] = {}
    if repo:
        body["repo"] = repo
    if project_id:
        body["project_id"] = project_id
    if ref:
        body["ref"] = ref
    return body


def _clean_path(args: Mapping[str, Any], *, required: bool) -> str:
    path = _opt_str(args, "path") or ""
    if required and not path:
        raise refusal(400, "INVALID_INPUT", "path is required.")
    if path.startswith("/") or "\x00" in path or any(seg == ".." for seg in path.split("/")):
        raise refusal(400, "INVALID_INPUT", "path must be relative to the repo root, with no '..'.")
    return path.strip("/")


def build_read_args(action: str, args: Mapping[str, Any]) -> Tuple[Dict[str, str], Dict[str, Any], Dict[str, Any]]:
    """Return (snapshot target, args for the read function, notes about clamped values)."""
    target = _target(args)
    notes: Dict[str, Any] = {}
    if action == "code.tree":
        depth = _opt_int(args, "depth", 1, 1)
        if depth > MAX_TREE_DEPTH:
            notes["depth_applied"] = MAX_TREE_DEPTH
            depth = MAX_TREE_DEPTH
        return target, {"path": _clean_path(args, required=False), "depth": depth}, notes
    if action == "code.get":
        start = _opt_int(args, "line_start", 1, 1)
        end = _opt_int(args, "line_end", None, 1)
        if end is None:
            end = start + MAX_GET_LINES - 1
        if end < start:
            raise refusal(400, "INVALID_INPUT", "line_end must not be before line_start.")
        if end - start + 1 > MAX_GET_LINES:
            raise refusal(413, "RANGE_TOO_LARGE", f"{end - start + 1} lines were asked for; the limit is {MAX_GET_LINES}.")
        return target, {"path": _clean_path(args, required=True), "line_start": start, "line_end": end}, notes
    if action == "code.search":
        pattern = args.get("pattern")
        if not isinstance(pattern, str) or not pattern:
            raise refusal(400, "INVALID_INPUT", "pattern is required.")
        if len(pattern) > 500 or "\x00" in pattern:
            raise refusal(422, "PATTERN_INVALID", "the pattern is longer than 500 characters or has a NUL byte.")
        regex = args.get("regex", False)
        if not isinstance(regex, bool):
            raise refusal(400, "INVALID_INPUT", "regex must be true or false.")
        glob = _opt_str(args, "path_glob") or ""
        if len(glob) > 200 or glob.startswith("/") or ".." in glob.split("/"):
            raise refusal(400, "INVALID_INPUT", "path_glob must be a relative glob under 200 characters.")
        context = _opt_int(args, "context_lines", 0, 0)
        if context > MAX_CONTEXT_LINES:
            raise refusal(400, "INVALID_INPUT", f"context_lines is at most {MAX_CONTEXT_LINES}.")
        max_results = _opt_int(args, "max_results", DEFAULT_MAX_RESULTS, 1)
        if max_results > MAX_RESULTS_CAP:
            notes["max_results_applied"] = MAX_RESULTS_CAP
            max_results = MAX_RESULTS_CAP
        read_args: Dict[str, Any] = {
            "pattern": pattern,
            "regex": regex,
            "context_lines": context,
            "max_results": max_results,
        }
        if glob:
            read_args["path_glob"] = glob
        return target, read_args, notes
    raise refusal(400, "INVALID_INPUT", f"{action} is not a code read action.")


def unknown_arguments(action: str, args: Mapping[str, Any]) -> List[str]:
    """The names in ``args`` that ``action`` does not accept, sorted.

    A null-valued unknown name carries nothing a session could misread (it asked for no range, no depth), and
    clients that fill every field of a form send nulls, so it is ignored, as before; a null on an accepted name
    is read as absent. Any unknown name with a value is refused."""
    accepted = set(ACCEPTED_ARGS.get(action, ()))
    return sorted(str(k) for k, v in args.items() if k not in accepted and v is not None)


def unknown_argument_refusal(action: str, unknown: List[str]) -> CodeReadError:
    """Name every unknown argument, hint at a likely intended one, and list the accepted names."""
    import difflib

    accepted = ACCEPTED_ARGS.get(action, ())
    parts = []
    for name in unknown:
        guess = NEAR_MISSES.get(name.lower())
        if guess not in accepted:
            close = difflib.get_close_matches(name, accepted, n=1, cutoff=0.7)
            guess = close[0] if close else None
        parts.append(f"'{name}'" + (f" (did you mean '{guess}'?)" if guess else ""))
    listed = ", ".join(accepted) if accepted else "none (it takes no arguments)"
    message = (
        f"{action} does not accept {', '.join(parts)}. Nothing was read. Accepted arguments: {listed}."
    )
    return refusal(400, "UNKNOWN_ARGUMENT", message, action=action, unknown=", ".join(unknown), accepted=", ".join(accepted))


# ---------------------------------------------------------------------------
# The client
# ---------------------------------------------------------------------------

SnapshotCall = Callable[[Dict[str, str], float], Tuple[int, Dict[str, Any]]]
ReadInvoke = Callable[[Dict[str, Any], float], Dict[str, Any]]
RegistryCall = Callable[[], Dict[str, Any]]


@dataclass
class CodeReadClient:
    snapshot: SnapshotCall
    invoke: ReadInvoke
    registry: RegistryCall
    installation: Optional[Callable[[], Optional[Dict[str, Any]]]] = None
    clock: Callable[[], float] = field(default=time.monotonic)

    # -- the three reads that need a snapshot ------------------------------

    def read(self, action: str, args: Mapping[str, Any]) -> Dict[str, Any]:
        started = self.clock()
        min_read = MIN_SEARCH_READ_SECONDS if action == "code.search" else MIN_READ_SECONDS
        try:
            unknown = unknown_arguments(action, args)
            if unknown:
                raise unknown_argument_refusal(action, unknown)
            target, read_args, notes = build_read_args(action, args)
            repo, ref, commit = self._snapshot(target, started, min_read)
            raw = None
            for attempt in (1, 2):
                remaining = TOTAL_BUDGET_SECONDS - (self.clock() - started)
                if remaining < min_read:
                    raise refusal(
                        504,
                        "READ_TIMEOUT",
                        "the snapshot is ready but too little time was left to read it.",
                        repo=repo,
                        commit=commit,
                    )
                raw = self._invoke(action, repo, ref, commit, read_args, remaining)
                if attempt == 1 and _is_snapshot_not_found(raw):
                    # The fill said the snapshot exists and the read function could not find it: fill once more.
                    repo, ref, commit = self._snapshot(target, started, min_read)
                    continue
                break
            result = self._shape(action, raw, repo, ref, commit)
            result.update(notes)
            return scrub(result)
        except CodeReadError as exc:
            return scrub(error_payload(exc))

    def _snapshot(self, target: Dict[str, str], started: float, min_read: float = MIN_READ_SECONDS) -> Tuple[str, str, str]:
        budget = min(SNAPSHOT_TIMEOUT_SECONDS, max(1.0, TOTAL_BUDGET_SECONDS - (self.clock() - started) - min_read))
        try:
            status, payload = self.snapshot(target, budget)
        except SnapshotTimeout:
            raise refusal(
                504,
                "SNAPSHOT_PREPARING",
                f"the snapshot of {target.get('repo') or target.get('project_id')} is being prepared.",
            ) from None
        if status != 200 or not isinstance(payload, dict) or payload.get("success") is False:
            err = (payload or {}).get("error") if isinstance(payload, dict) else None
            code, message, extra = _read_error(err, status)
            details: Dict[str, Any] = {}
            if isinstance(extra.get("upstream_status"), int):
                details["upstream_status"] = extra["upstream_status"]
            raise refusal(_status_for(status, code), code, message, **details)
        repo, ref, commit = payload.get("repo"), payload.get("ref"), payload.get("commit")
        if not (isinstance(repo, str) and isinstance(ref, str) and isinstance(commit, str)):
            raise refusal(502, "INTERNAL_ERROR", "the snapshot route answered without repo, ref and commit.")
        return repo, ref, commit

    def _invoke(self, action: str, repo: str, ref: str, commit: str, read_args: Dict[str, Any], remaining: float) -> Dict[str, Any]:
        verb = action.split(".", 1)[1]
        payload = {"action": verb, "repo": repo, "ref": ref, "commit": commit, "args": read_args}
        try:
            return self.invoke(payload, remaining)
        except ReadUnavailable as exc:
            raise refusal(502, "READ_UNAVAILABLE", f"the code read function is not reachable ({exc.reason}).", repo=repo, commit=commit) from None

    def _shape(self, action: str, raw: Any, repo: str, ref: str, commit: str) -> Dict[str, Any]:
        """The read function answers one flat object: {status, success, repo, ref, commit, ...fields} or
        {status, success: false, error: {code, message, ...}}. SEARCH_TIMEOUT carries its partial matches
        at the top level."""
        if not isinstance(raw, dict):
            raise refusal(502, "INTERNAL_ERROR", "the read function answered with something that is not an object.")
        error = raw.get("error")
        if error or raw.get("success") is False:
            code, message, extra = _read_error(error, int(raw.get("status") or raw.get("statusCode") or 500))
            if code == "SEARCH_TIMEOUT":
                body = {k: v for k, v in raw.items() if k not in ("status", "statusCode", "success", "error")}
                body["truncated"] = True
                body["notice"] = refusal(504, code, message).message
                body.update({"repo": repo, "ref": ref, "commit": commit, "success": True})
                return body
            if code == "SNAPSHOT_NOT_FOUND":
                raise refusal(404, code, "the snapshot was filled but is not readable yet.", repo=repo, commit=commit)
            details = {k: v for k, v in extra.items() if k in ("type", "size", "total_lines", "reason")}
            raise refusal(_status_for(None, code), code, message, repo=repo, commit=commit, **details)
        out = {k: v for k, v in raw.items() if k not in ("status", "statusCode", "success", "error")}
        out.update({"success": True, "repo": repo, "ref": ref, "commit": commit})
        return out

    # -- code.repos -----------------------------------------------------------

    def repos(self, args: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
        unknown = unknown_arguments("code.repos", args or {})
        if unknown:
            return scrub(error_payload(unknown_argument_refusal("code.repos", unknown)))
        # The registry and the installation list are read at the same time, each under one deadline:
        # the installation route can take several seconds on a cold call, and the two must not add up
        # past the 30 s the function has. A list that does not arrive in time leaves the unclassified
        # count unknown (null); a registry that does not arrive is a retryable error.
        import concurrent.futures

        pool = concurrent.futures.ThreadPoolExecutor(max_workers=2, thread_name_prefix="code-repos")
        try:
            reg_future = pool.submit(self.registry)
            inst_future = pool.submit(self.installation) if self.installation is not None else None
            deadline = self.clock() + REPOS_DEADLINE_SECONDS
            try:
                reg = reg_future.result(timeout=max(0.1, deadline - self.clock()))
            except concurrent.futures.TimeoutError:
                return scrub(error_payload(refusal(
                    504, "READ_TIMEOUT", "the repo registry did not answer in time.",
                )))
            except Exception:  # noqa: BLE001
                reg = {"success": False, "error": {"message": "the registry call failed"}}
            installation = None
            if inst_future is not None:
                try:
                    installation = inst_future.result(timeout=max(0.1, deadline - self.clock()))
                except Exception:  # noqa: BLE001 - a slow or failed probe leaves the count unknown, never zero
                    installation = None
        finally:
            pool.shutdown(wait=False)
        if not isinstance(reg, dict) or reg.get("success") is False or "error" in reg and "entries" not in reg:
            msg = ""
            err = reg.get("error") if isinstance(reg, dict) else None
            if isinstance(err, dict):
                msg = str(err.get("message") or "")
            return scrub(error_payload(refusal(502, "INTERNAL_ERROR", f"the repo registry could not be read. {msg}".strip())))
        rows: List[Dict[str, Any]] = []
        seen = set()
        for entry in reg.get("entries") or []:
            repo = str(entry.get("repo") or "")
            if not repo:
                continue
            seen.add(repo.lower())
            row = {
                "repo": repo,
                "state": "readable" if entry.get("read_class") == "readable" else "excluded",
                "default_ref": entry.get("default_ref") or None,
                "project_id": entry.get("project_id"),
            }
            rows.append(row)
        unclassified: Optional[List[str]] = None
        if isinstance(installation, dict) and isinstance(installation.get("repos"), list):
            unclassified = sorted({str(r) for r in installation["repos"] if str(r).lower() not in seen})
            for repo in unclassified:
                rows.append({"repo": repo, "state": "unclassified", "default_ref": None, "project_id": None})
        rows.sort(key=lambda r: r["repo"].lower())
        out: Dict[str, Any] = {
            "success": True,
            "repos": rows,
            "counts": {
                "readable": sum(1 for r in rows if r["state"] == "readable"),
                "excluded": sum(1 for r in rows if r["state"] == "excluded"),
                "unclassified": (len(unclassified) if unclassified is not None else None),
            },
            "unclassified_known": unclassified is not None,
            "note": (
                "unclassified repos fail closed; io marks a repo readable or excluded on its project record."
                if unclassified is not None
                else "The installation's repo list was not available, so unclassified repos are not shown; "
                "an unlisted repo still fails closed."
            ),
        }
        return scrub(out)


def _is_snapshot_not_found(raw: Any) -> bool:
    err = raw.get("error") if isinstance(raw, dict) else None
    return isinstance(err, dict) and str(err.get("code") or "").upper() == "SNAPSHOT_NOT_FOUND"


def _status_for(http_status: Optional[int], code: str) -> int:
    table = {
        "REPO_NOT_REGISTERED": 404,
        "REPO_EXCLUDED": 403,
        "REF_NOT_FOUND": 404,
        "PATH_NOT_FOUND": 404,
        "BINARY_FILE": 415,
        "RANGE_TOO_LARGE": 413,
        "PATTERN_INVALID": 422,
        "SEARCH_TIMEOUT": 504,
        "SNAPSHOT_TOO_LARGE": 413,
        "FILL_TIMEOUT": 504,
        "SNAPSHOT_NOT_FOUND": 404,
        "NOT_FOUND": 404,
        "LOG_NOT_AVAILABLE": 404,
        "DESK_READ_ERROR": 500,
        "SNAPSHOT_REJECTED": 422,
        "LINK_NOT_READABLE": 422,
        "PLANE_UNKNOWN": 500,
        "PLANE_PREFIX_MISMATCH": 500,
        "UPSTREAM_GITHUB": 502,
        "SNAPSHOT_STORE_ERROR": 500,
        "PERMISSION_DENIED": 403,
        "REPO_REQUIRED": 400,
        "INVALID_INPUT": 400,
        "UNKNOWN_ARGUMENT": 400,
    }
    if code in table:
        return table[code]
    return int(http_status) if isinstance(http_status, int) and http_status >= 400 else 500


def _read_error(error: Any, http_status: int) -> Tuple[str, str, Dict[str, Any]]:
    """(code, message, extra) from an error object of the snapshot route or the read function."""
    if isinstance(error, dict):
        code = str(error.get("code") or "").strip().upper()
        message = str(error.get("message") or "").strip()
        extra = {k: v for k, v in error.items() if k not in ("code", "message")}
    elif isinstance(error, str):
        code, message, extra = "", error.strip(), {}
    else:
        code, message, extra = "", "", {}
    if code not in _REFUSALS:
        code = "INTERNAL_ERROR" if http_status >= 500 or not code else code
        if code not in _REFUSALS:
            code = "INTERNAL_ERROR"
    return code, (message or f"the request failed with status {http_status}."), extra
