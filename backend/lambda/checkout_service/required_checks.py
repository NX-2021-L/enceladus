"""ENC-TSK-U76 (ENC-ISS-A17, DOC-5D3F3FBF2647): the required workflow checks of a task's components at merged-main.

A component row may list ``required_checks``: workflow files in the exact-file form claims use
(``owner/repo:.github/workflows/design-fidelity.yml``). At merged-main every listed file of the pull request's
repository needs a run on the pull request's head commit, event ``pull_request``, whose newest run concluded
``success``. A skipped, neutral, unfinished, missing or unreadable run does not pass.

The components are the pinned ``checkout_components`` and the owners the scope verdict named for the changed
files, never the task's current ``components``. With no verdict the owners are not known, so every component that
holds a claim in the repository's stored manifest stands in for them (ENC-TSK-U87). A repository with no manifest
row has no claims. A manifest that cannot be read is unreadable.

This check has its own switch, REQUIRED_CHECKS_MODE: off, observe (the default, logs only) or enforce. It does
not follow the scope check's mode row. Reads only; lambda_function writes the log line.

PRECONDITION FOR ENFORCE: the scope check produces a verdict for every code task. Without one a task answers for
the checks of every component that claims files in the repository, its own changes or not. Nobody sets enforce
without io's word.

A no_code task never reaches merged-main, so under the same switch it may not use a component that lists
``required_checks``, whatever that component's required_transition_type (``judge_no_code``).
"""

from __future__ import annotations

import logging
import os
import re
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)  # its own: production's function has no log level setting, and the root logger drops INFO there

OFF, OBSERVE, ENFORCE = "off", "observe", "enforce"
MODE_ENV = "REQUIRED_CHECKS_MODE"
FIELD = "required_checks"
#: how long one judgement may take, component rows and GitHub together
BUDGET_SECONDS = 6.0
#: left alone for the handler's later writes, out of the function's timeout (as the scope check leaves it)
KEEP_SECONDS = 8.0
REQUEST_SECONDS = 3.0
PAGE = 100
MAX_PAGES = 5
#: how long the no_code check may wait for the component rows; observe only logs, so it waits less
NO_CODE_SECONDS = {"observe": 0.5, "enforce": 3.0}

_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_ENTRY_RE = re.compile(r"^([A-Za-z0-9._-]+/[A-Za-z0-9._-]+):(\.github/workflows/[^/*]+\.ya?ml)$")

REFUSED = "REQUIRED_CHECKS_NOT_PASSED"
UNREADABLE = "REQUIRED_CHECKS_UNREADABLE"
NO_CODE = "REQUIRED_CHECKS_NO_CODE"


class Unreadable(Exception):
    """A read this check rests on did not answer in full."""


@dataclass
class Deps:
    #: component_id -> the registry row as a plain dict, None when there is no such row. Raises when unreadable.
    component: Callable[[str], Optional[Mapping[str, Any]]]
    #: (repo, path, timeout) -> (status, body): one GitHub GET, actions and pull_requests read, this repository only
    github: Callable[[str, str, float], Tuple[int, Any]]
    #: repo -> the component ids holding a claim in its stored manifest. Raises when unreadable.
    manifest: Callable[[str], List[str]] = lambda repo: []
    clock: Callable[[], float] = time.monotonic
    #: seconds left of the function's timeout
    time_left: Callable[[], float] = lambda: float("inf")


def mode() -> str:
    value = os.environ.get(MODE_ENV, "").strip().lower()
    return value if value in (OFF, ENFORCE) else OBSERVE


def _ids(value: Any) -> List[str]:
    if not isinstance(value, (list, tuple, set)):
        return []
    return [str(v).strip() for v in value if str(v or "").strip()]


def _verdict_owners(verdict: Optional[Mapping[str, Any]]) -> Optional[List[str]]:
    """The owners of the changed files, None when there is no verdict to read them from."""
    if not isinstance(verdict, Mapping) or verdict.get("result") not in ("pass", "fail"):
        return None
    owners = verdict.get("owners")
    if not isinstance(owners, Mapping):
        return None
    return [str(cid) for cid in owners]


def _required(deps: Deps, components: List[str], repo: str) -> Dict[str, List[str]]:
    """workflow path -> the components that require it, for one repository."""
    required: Dict[str, List[str]] = {}
    for component_id in components:
        try:
            row = deps.component(component_id)
        except Exception as exc:  # noqa: BLE001
            raise Unreadable(f"component {component_id}: {type(exc).__name__}") from exc
        entries = (row or {}).get(FIELD)
        if not entries:
            continue
        if not isinstance(entries, (list, tuple, set)):
            raise Unreadable(f"component {component_id}: {FIELD} is not a list")
        for entry in entries:
            found = _ENTRY_RE.match(str(entry))
            if not found:
                raise Unreadable(f"component {component_id}: {FIELD} entry {entry!r} is not a workflow file")
            if found.group(1).lower() == repo.lower():
                required.setdefault(found.group(2), []).append(component_id)
    return required


def _get(deps: Deps, repo: str, path: str, deadline: float) -> Mapping[str, Any]:
    left = deadline - deps.clock()
    if left <= 0:
        raise Unreadable("time budget spent")
    try:
        status, body = deps.github(repo, f"/repos/{repo}{path}", min(REQUEST_SECONDS, left))
    except Exception as exc:  # noqa: BLE001
        raise Unreadable(f"GitHub: {type(exc).__name__}") from exc
    if status != 200 or not isinstance(body, Mapping):
        raise Unreadable(f"GitHub answered {status}")
    return body


def _runs(deps: Deps, repo: str, head: str, deadline: float) -> List[Mapping[str, Any]]:
    runs: List[Mapping[str, Any]] = []
    for page in range(1, MAX_PAGES + 1):
        data = _get(deps, repo, f"/actions/runs?head_sha={head}&event=pull_request&per_page={PAGE}&page={page}",
                    deadline)
        batch = data.get("workflow_runs")
        total = data.get("total_count")
        if not isinstance(batch, list) or not isinstance(total, int):
            raise Unreadable("the run list is malformed")
        runs.extend(batch)
        if len(runs) >= total:
            return runs
        if not batch:
            break
    raise Unreadable("the run list was cut short")


def _order(run: Mapping[str, Any]) -> Tuple[int, int, int]:
    return tuple(int(run.get(k) or 0) for k in ("run_number", "run_attempt", "id"))


def _result_of(runs: List[Mapping[str, Any]], workflow: str, head: str) -> Dict[str, Any]:
    mine = [
        r for r in runs
        if str(r.get("path") or "").split("@", 1)[0] == workflow
        and r.get("event") == "pull_request" and r.get("head_sha") == head
    ]
    if not mine:
        return {"workflow": workflow, "result": "missing"}
    newest = max(mine, key=_order)
    result = str(newest.get("conclusion") or newest.get("status") or "unknown")
    return {"workflow": workflow, "result": result, "run_id": newest.get("id"), "url": newest.get("html_url")}


def _time_for(deps: Deps, cap: float) -> float:
    seconds = min(cap, deps.time_left() - KEEP_SECONDS)
    if seconds <= 0:
        raise Unreadable("no time left for the required checks")
    return seconds


def _read_checks(deps: Deps, pinned: List[str], owners: Optional[List[str]], repo: str, pr_id: int,
                 deadline: float) -> Tuple[str, List[Dict[str, Any]]]:
    """(head commit, one result for each required workflow); both empty when nothing is required."""
    if owners is None:
        try:
            owners = _ids(deps.manifest(repo))
        except Exception as exc:  # noqa: BLE001
            raise Unreadable(f"manifest of {repo}: {type(exc).__name__}") from exc
    components = sorted(set(pinned) | set(owners))
    required = _required(deps, components, repo)
    if not required:
        return "", []
    head = str((_get(deps, repo, f"/pulls/{int(pr_id)}", deadline).get("head") or {}).get("sha") or "")
    if not _SHA_RE.match(head):
        raise Unreadable("the pull request names no head commit")
    runs = _runs(deps, repo, head, deadline)
    return head, [{**_result_of(runs, workflow, head), "component_ids": component_ids}
                  for workflow, component_ids in sorted(required.items())]


def judge(deps: Deps, task: Mapping[str, Any], verdict: Optional[Mapping[str, Any]], repo: str,
          pr_id: int) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """(refusal, record). The refusal is set only in enforce. The record is None when the check is off or has
    nothing to keep on the task."""
    current = mode()
    if current == OFF:
        return None, None
    record: Dict[str, Any] = {"mode": current, "repo": repo, "pr_id": int(pr_id), "checks": []}
    code = ""
    why = ""
    try:
        owners = _verdict_owners(verdict)
        pinned = _ids(task.get("checkout_components"))
        seconds = _time_for(deps, BUDGET_SECONDS)
        deadline = deps.clock() + seconds  # starts here: the component reads spend it too
        if owners is None:
            record["owners"] = "unknown"
        head, checks = bounded(lambda: _read_checks(deps, pinned, owners, repo, pr_id, deadline), seconds)
        if head:
            record["head_sha"] = head
        record["checks"] = checks
        failed = [c for c in record["checks"] if c["result"] != "success"]
        if failed:
            code = REFUSED
            why = "; ".join(f"{c['workflow']}: {c['result']}" for c in failed)
            if owners is None:
                why += (" (there is no scope verdict, so the owners of the changed files are not known and every "
                        "component that claims files in this repository counts)")
    except Unreadable as exc:
        code, why = UNREADABLE, str(exc)
    if not code and not record["checks"]:
        return None, None
    record["result"] = "fail" if code else "pass"
    if code:
        record["code"], record["why"] = code, why
    logger.info("[REQUIRED-CHECKS] mode=%s result=%s code=%s repo=%s pr=%s", current, record["result"],
                code or "-", repo, pr_id)
    if current != ENFORCE:
        return None, record if record["checks"] else None  # without a run to keep, the log line is all
    if not code:
        return None, record
    return {
        "status": 503 if code == UNREADABLE else 409,
        "code": code,
        "message": f"merged-main refused: required checks of pull request #{pr_id} of {repo} have not passed: {why}. "
                   "Nothing was written.",
        "details": record,
    }, record


def judge_no_code(deps: Deps, components: List[str]) -> Optional[Dict[str, Any]]:
    """The refusal of a no_code task that uses a component listing required_checks. Set only in enforce."""
    current = mode()
    if current == OFF:
        return None
    listed: List[str] = []
    code = why = ""

    def read() -> List[str]:
        found = []
        for component_id in sorted(set(_ids(components))):
            try:
                row = deps.component(component_id)
            except Exception as exc:  # noqa: BLE001
                raise Unreadable(f"component {component_id}: {type(exc).__name__}") from exc
            if (row or {}).get(FIELD):
                found.append(component_id)
        return found

    try:
        listed = bounded(read, _time_for(deps, NO_CODE_SECONDS[current]))
        if listed:
            code = NO_CODE
            why = (f"{', '.join(listed)} lists required_checks, which only a pull request can pass; "
                   "use a transition_type that reaches merged-main")
    except Unreadable as exc:
        code, why = UNREADABLE, str(exc)
    if not code:
        return None
    logger.info("[REQUIRED-CHECKS] mode=%s result=fail code=%s arc=no_code", current, code)
    if current != ENFORCE:
        return None
    return {
        "status": 503 if code == UNREADABLE else 409,
        "code": code,
        "message": f"no_code refused: {why}. Nothing was written.",
        "details": {"mode": current, "components": listed},
    }


def bounded(work: Callable[[], Any], seconds: float) -> Any:
    """work()'s answer, or Unreadable when it has not answered in time. What it raises is raised here."""
    box: List[Tuple[bool, Any]] = []

    def run() -> None:
        try:
            box.append((True, work()))
        except BaseException as exc:  # noqa: BLE001 - raised again in the caller
            box.append((False, exc))

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(seconds)
    if not box:
        raise Unreadable("the component registry did not answer in time")
    ok, value = box[0]
    if not ok:
        raise value
    return value


def note(record: Mapping[str, Any]) -> str:
    """The worklog line that keeps the runs on the task."""
    checks = ", ".join(
        f"{c['workflow']}={c['result']}" + (f" {c['url']}" if c.get("url") else "") for c in record.get("checks", [])
    )
    text = f"[REQUIRED-CHECKS] mode={record['mode']} result={record['result']} pr={record['pr_id']}"
    if record.get("head_sha"):
        text += f" head={record['head_sha']}"
    if record.get("code"):
        text += f" code={record['code']}"
    if checks:
        text += f" | {checks}"
    return text
