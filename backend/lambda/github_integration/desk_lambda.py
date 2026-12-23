"""desk_lambda.py -- github.deploy.lambda: the Lambda deploy evidence of a Gen2 deploy job (ENC-TSK-T66-0P lane D, G1).

A lambda_deploy task needs ``lambda_deploy_evidence`` {function_name, version, updated_at, status 'Success'} at
deploy-success. No MCP action could supply it, and the one AWS call that does (GetFunctionConfiguration) is the wrong
source: it also returns every environment variable of the function, and some hold keys. The Gen2 deploy job prints what
is needed per function, and the desk's token already reads job logs, so this read takes it from there:

    + <function> → live:<version> (direct)                      _deploy.yml, the direct alias path (gamma)
    OK <function>: LastModified=<ts>                            tools/assert_post_deploy_freshness.py (gamma)

What it refuses, so that a line in a log cannot be made up by a caller or by another workflow:

* the job must be completed with conclusion success, and belong to a run of ``.github/workflows/_deploy.yml``
  (the run's own ``path``, never a name the caller gives), on this repo (not a fork), on the repo's working or
  production branch, from a push or a dispatch;
* the function name matches in full, never by prefix (...-gamma is not ...-auto-gamma). More than one version line
  for the function in the job is refused (AMBIGUOUS_VERSION). A function that is not in the job is
  FUNCTION_NOT_IN_DEPLOY. A function the job deployed through CodeDeploy (production's canary path) prints no version:
  the answer is NO_VERSION_IN_LOG and it says so. Nothing is guessed;
* the answer never carries log text: the four evidence fields, the commit, run and job ids and the environment.

Everything outside this module (the HTTP, the log stream, the clock) is passed in, so the tests use no network.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

DEPLOY_WORKFLOW_PATH = ".github/workflows/_deploy.yml"
ALLOWED_EVENTS = ("push", "workflow_dispatch", "workflow_call")
FUNCTION_RE = re.compile(r"^[A-Za-z0-9_.-]{1,140}$")
LOG_READ_CAP_BYTES = 24 * 1024 * 1024
MAX_MATCHING_LINES = 200

_TS_PREFIX = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?Z ?")
_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_LIVE = re.compile(r"^\+ (?P<fn>\S+) (?:\u2192|->) live:(?P<ver>\d{1,9}) \(direct\)\s*$")
_CODEDEPLOY = re.compile(r"^\+ (?P<fn>\S+) (?:\u2192|->) CodeDeploy deployment (?P<dep>d-[A-Z0-9]+)")
_FRESH = re.compile(r"^OK (?P<fn>\S+): LastModified=(?P<lm>\S+)\s*$")


class LambdaDeployError(Exception):
    def __init__(self, status: int, code: str, message: str, **details: Any):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.details = details


def _fail(status: int, code: str, message: str, **details: Any) -> LambdaDeployError:
    return LambdaDeployError(status, code, message, **details)


def _clean(line: str) -> Tuple[str, str]:
    """(timestamp or '', the line without its GitHub timestamp prefix and colour codes)."""
    line = _ANSI.sub("", line.rstrip("\r\n"))
    m = _TS_PREFIX.match(line)
    if not m:
        return "", line.strip()
    return m.group(1) + "Z", line[m.end():].strip()


def matching_lines(chunks: Iterable[bytes], function_name: str, cap_bytes: int = LOG_READ_CAP_BYTES) -> Tuple[List[str], bool]:
    """Keep only the log lines that name ``function_name`` (at most MAX_MATCHING_LINES), reading at most ``cap_bytes``.
    Returns (lines, read_was_cut_short). Memory stays small however large the log is."""
    needle = function_name.encode("utf-8")
    kept: List[str] = []
    rest = b""
    total = 0
    cut = False
    for chunk in chunks:
        total += len(chunk)
        data = rest + chunk
        parts = data.split(b"\n")
        rest = parts.pop()
        for raw in parts:
            if needle in raw and len(kept) < MAX_MATCHING_LINES:
                kept.append(raw.decode("utf-8", "replace"))
        if total >= cap_bytes:
            cut = True
            break
    if rest and needle in rest and len(kept) < MAX_MATCHING_LINES:
        kept.append(rest.decode("utf-8", "replace"))
    return kept, cut


def _iso_from_lastmodified(value: str) -> Optional[str]:
    """Lambda's LastModified, '2026-12-23T10:46:06.000+0000', in the form the validator takes."""
    m = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?(Z|[+-]\d\d:?\d\d)$", value)
    if not m:
        return None
    zone = m.group(2)
    if zone == "Z":
        zone = "+00:00"
    elif ":" not in zone:
        zone = zone[:3] + ":" + zone[3:]
    out = m.group(1) + zone
    try:
        datetime.fromisoformat(out)
    except ValueError:
        return None
    return out


def evidence_from_lines(lines: Sequence[str], function_name: str) -> Dict[str, Any]:
    """The evidence for ``function_name`` from the log lines that name it. Raises LambdaDeployError."""
    live: List[Tuple[str, str]] = []  # (version, timestamp of the line)
    codedeploy = False
    fresh: List[str] = []
    for raw in lines:
        stamp, text = _clean(raw)
        m = _LIVE.match(text)
        if m and m.group("fn") == function_name:
            live.append((m.group("ver"), stamp))
            continue
        m = _CODEDEPLOY.match(text)
        if m and m.group("fn") == function_name:
            codedeploy = True
            continue
        m = _FRESH.match(text)
        if m and m.group("fn") == function_name:
            iso = _iso_from_lastmodified(m.group("lm"))
            if iso:
                fresh.append(iso)
    if len(live) > 1:
        raise _fail(
            409, "AMBIGUOUS_VERSION",
            f"the job printed {len(live)} version lines for {function_name}; the evidence needs exactly one, so none is returned",
            versions=[v for v, _ in live],
        )
    if not live:
        if codedeploy:
            raise _fail(
                409, "NO_VERSION_IN_LOG",
                f"{function_name} was deployed through CodeDeploy (the canary path), and the job log does not print the "
                "published version on that path. Nothing is guessed. The version is not available from this source. "
                "A task in that position can use the github_pr_deploy arc, with the job object from github.run.jobs as its "
                "deploy evidence.",
            )
        raise _fail(
            404, "FUNCTION_NOT_IN_DEPLOY",
            f"the job log has no deploy line for {function_name}. This may not be the deploy job: the deploy job of a Gen2 run has a "
            "name that starts with \"Deploy\" (github.run.jobs {repo, run_id} lists the jobs of a run; the preflight, resolve, build and "
            "record jobs print no deploy lines). It may also be that the function was not part of this deploy, or that function_name is "
            "not the full name (for example enceladus-checkout-service-gamma).",
        )
    version, stamp = live[0]
    if fresh:
        updated_at = fresh[-1]
    elif stamp:
        updated_at = stamp
    else:
        raise _fail(
            409, "NO_TIMESTAMP_IN_LOG",
            f"the job log printed the version of {function_name} with no LastModified line and no line timestamp",
        )
    return {"function_name": function_name, "version": version, "updated_at": updated_at, "status": "Success"}


def environment_of(function_name: str) -> str:
    """Derived from the function name (gamma functions end in -gamma; production's have no suffix)."""
    return "v4-gamma" if function_name.endswith("-gamma") else "v3-prod"


def check_job(job: Mapping[str, Any], run: Mapping[str, Any], repo: str, allowed_branches: Sequence[str]) -> None:
    """The job and run rules. Raises LambdaDeployError on the first one broken."""
    if job.get("status") != "completed" or job.get("conclusion") != "success":
        raise _fail(
            409, "JOB_NOT_GREEN",
            f"the job is {job.get('status')}/{job.get('conclusion')}; the evidence is read from a completed, successful job only",
        )
    # the run's own path, as GitHub gives it: the workflow file, with the ref after an "@" ('...yml@refs/heads/v4/main')
    if str(run.get("path") or "").split("@", 1)[0] != DEPLOY_WORKFLOW_PATH:
        raise _fail(
            403, "NO_LAMBDA_SOURCE",
            f"this job is not a run of {DEPLOY_WORKFLOW_PATH}, the Gen2 Lambda deploy workflow; it is not a source of "
            "Lambda deploy evidence",
        )
    if str(run.get("event") or "") not in ALLOWED_EVENTS:
        raise _fail(403, "RUN_EVENT_NOT_ALLOWED", f"the run's event is {run.get('event')!r}; only a push or a dispatch of the deploy workflow counts")
    head_repo = str((run.get("head_repository") or {}).get("full_name") or "").lower()
    if head_repo and head_repo != repo.lower():
        raise _fail(403, "RUN_FROM_A_FORK", "the run's head repository is not this repository")
    if str(run.get("head_branch") or "") not in set(allowed_branches):
        raise _fail(
            403, "BRANCH_NOT_ALLOWED",
            f"the run is on branch {run.get('head_branch')!r}; the evidence is read only from a run on the repo's working or "
            "production branch: " + ", ".join(sorted(set(allowed_branches))),
        )
    if int(job.get("run_id") or 0) != int(run.get("id") or -1):
        raise _fail(502, "UPSTREAM_GITHUB", "the job does not belong to the run GitHub returned")


def lambda_deploy(
    *,
    repo: str,
    job_id: int,
    function_name: str,
    allowed_branches: Sequence[str],
    get_json: Callable[[str, str], Any],
    read_log: Callable[[int, str], Iterable[bytes]],
) -> Dict[str, Any]:
    """github.deploy.lambda. ``get_json(path, what)`` reads the GitHub API for the repo; ``read_log(job_id, function)``
    yields the job log bytes. Returns the answer body; raises LambdaDeployError."""
    if not isinstance(function_name, str) or not FUNCTION_RE.match(function_name):
        raise _fail(400, "INVALID_INPUT", "function_name must be a plain Lambda function name")
    if not isinstance(job_id, int) or isinstance(job_id, bool) or job_id <= 0:
        raise _fail(400, "INVALID_INPUT", "job_id must be a positive integer (the id of the Gen2 deploy job)")
    job = get_json(f"/repos/{repo}/actions/jobs/{job_id}", "the job")
    run_id = int(job.get("run_id") or 0)
    if not run_id:
        raise _fail(502, "UPSTREAM_GITHUB", "GitHub returned a job with no run")
    run = get_json(f"/repos/{repo}/actions/runs/{run_id}", "the run")
    check_job(job, run, repo, allowed_branches)
    lines, cut = matching_lines(read_log(job_id, function_name), function_name)
    if cut:
        # a log read that stopped at its cap may have missed the line or a second one: nothing is returned from it
        raise _fail(
            502, "LOG_READ_INCOMPLETE",
            "the job log is larger than the desk reads; the version cannot be proved from a part of it",
        )
    evidence = evidence_from_lines(lines, function_name)
    return {
        "success": True,
        "repo": repo,
        "lambda_deploy_evidence": evidence,
        "head_sha": str(run.get("head_sha") or ""),
        "run_id": run_id,
        "job_id": job_id,
        "environment": environment_of(function_name),
        "source": "the Gen2 deploy job log (a line naming the function), read once; no AWS call",
            }
