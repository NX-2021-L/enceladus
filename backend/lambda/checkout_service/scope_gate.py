"""scope_gate.py -- where the scope verdict meets the checkout service (ENC-PLN-116 stage S3).

ENC-TSK-U27-0C, 0D, 0E, 0F (server side), 0G, 0J, 0K. Requirement: BRD DOC-1CF837073748 sections
5.1, 5.2 and 5.6. Shared names, shapes and codes: build contract DOC-BAB9E188BDBD.

The rule above all others (contract section 2): the checkout service is the write gate of every lane.
In ``observe`` (the default) and ``off`` nothing here refuses, raises or changes an answer that exists
today, whatever happens to a dependency. Three things hold that up:

1. ``lambda_function`` calls every hook through one wrapper that catches every exception.
2. A refusal is made in one place only, ``_Run.decide``, and only when the mode row says ``enforce``.
3. Every read and write runs on a worker thread and is waited for only so long (``_Run.call``), so a
   dependency that hangs costs a bounded time: 5 seconds for one verdict in observe.

In ``enforce`` a change set that could not be judged is refused (R4.2): once the mode row was read as
``enforce``, an unexpected error inside the gate is SCOPE_CHANGE_SET_UNAVAILABLE too. And nothing counts as
stored that the tracker did not take: without its pin a checkout is not made, and an answer names every other
field that was left out (``not_stored``).

No log line holds a file name, a session claim id or the text of an exception.
"""

from __future__ import annotations

import json
import logging
import re
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import scope_store
import scope_verdict as sv
from component_ownership import ownership_class  # scope_store puts it on sys.path in the source tree
from scope_store import ScopeUnavailable

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)  # its own: production's function has no log level setting, and the root logger drops INFO there

OFF, OBSERVE, ENFORCE = "off", "observe", "enforce"
_STRICTNESS = {OFF: 0, OBSERVE: 1, ENFORCE: 2}

#: Seconds one verdict may take, reads and writes together (contract section 2: 5 in observe). The
#: reads stop earlier, so that a verdict that was reached can still be stored.
TOTAL_SECONDS = {OFF: 5.0, OBSERVE: 5.0, ENFORCE: 15.0}
READ_SECONDS = {OFF: 4.0, OBSERVE: 4.0, ENFORCE: 11.0}
#: The mode row. It is always given this long, so a slow request cannot turn enforce into observe.
MODE_SECONDS = 1.5
#: One GitHub request.
GITHUB_SECONDS = 4.0
#: What is left alone for the handler's own later work, out of the function's 30 seconds.
KEEP_SECONDS = 8.0
KEEP_SECONDS_DESK_COMMIT = 22.0  # desk_commit.DEADLINE_SECONDS plus its own last calls

CHECKOUT = "checkout.task"
COMMITTED = "committed"
MERGED = "merged-main"
CLOSED = "closed"
DESK_COMMIT = "github.commit.create"
PR_GATE = "pr-commit-gate"
TRAIN_HEAD = "github.train.merge"

#: The tracker's code for the same rule at create and set (contract section 10, I7). At close it is a 409.
DOCUMENTATION_FOREIGN = "DOCUMENTATION_COMPONENT_FOREIGN"

#: Paths of each kind in the pull request gate's answer. The counts are always complete.
MAX_DETAIL_PATHS = 500

_SESSION_RE = re.compile(r"^ENC-SES-[0-9A-Z]+$")
_SCI_RE = re.compile(r"^SCI-[0-9a-f]{32}$")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")


@dataclass
class Deps:
    """Everything the gate touches outside itself. ``lambda_function`` builds one; tests build fakes."""

    ddb: Any  # a DynamoDB client with short timeouts
    components_table: str
    #: repo name -> the code registry's entry (``repo``, ``default_ref``, ``read_class``), None when not registered
    repo_entry: Callable[[str], Optional[Mapping[str, Any]]]
    #: (task, project_id) -> (owner, name) of the task's own repository
    task_repo: Callable[[Mapping[str, Any], str], Tuple[Optional[str], Optional[str]]]
    #: (repo, path, timeout) -> (status, body): one GitHub GET with a token for this repository only
    github: Callable[[str, str, float], Tuple[int, Any]]
    #: sci -> the claim's token record (``token_type``, ``session_id``, ``revoked``, ``ttl``)
    claim: Callable[[str], Optional[Mapping[str, Any]]]
    get_task: Callable[[str, str], Tuple[int, Any]]
    #: (project_id, task_id, field, value, provider) and (project_id, task_id, text, provider)
    set_field: Callable[[str, str, str, Any, str], Tuple[int, Any]]
    log: Callable[[str, str, str, str], Tuple[int, Any]]
    uses_github: Callable[[Any], bool]
    #: seconds left of the function's own time limit
    time_left: Callable[[], float] = lambda: 30.0
    clock: Callable[[], float] = time.monotonic
    now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _bounded(seconds: float, fn: Callable[..., Any], *args: Any) -> Any:
    """``fn(*args)`` on a daemon thread, waited for at most ``seconds``. A call that is still running then
    is left behind: it can finish its one request, and nothing waits for it."""
    if seconds <= 0:
        raise ScopeUnavailable("budget_spent")
    box: Dict[str, Any] = {}
    done = threading.Event()

    def work() -> None:
        try:
            box["value"] = fn(*args)
        except BaseException as exc:  # noqa: BLE001 -- handed to the caller below
            box["error"] = exc
        finally:
            done.set()

    threading.Thread(target=work, daemon=True, name="scope-gate").start()
    if not done.wait(seconds):
        raise ScopeUnavailable("budget_spent")
    error = box.get("error")
    if isinstance(error, Exception):
        raise error
    if error is not None:
        raise ScopeUnavailable(f"stopped:{type(error).__name__}")
    return box.get("value")


def _plain(value: Any) -> Any:
    """The value as JSON types only, so that adding it to an answer can never break that answer."""
    return json.loads(json.dumps(value, default=str))


def _ids(value: Any) -> List[str]:
    """A list of component ids, sorted and unique. A list stored as a JSON string is read too."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return []
    if not isinstance(value, (list, tuple, set)):
        return []
    return sorted({str(v).strip() for v in value if str(v).strip()})


def _held_latch(task: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """The task's latch, or None. The tracker reads it the same way: a latch is a map that is not empty."""
    held = task.get("scope_latch")
    return dict(held) if isinstance(held, Mapping) and held else None


def _count(value: Any) -> str:
    return "-" if value is None else str(value)


def _int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _word(value: Any) -> str:
    """One word for a log line. A repository name can come from a request: it may not start a new line there."""
    return re.sub(r"[^A-Za-z0-9_./*-]", "?", str(value or ""))[:200] or "-"


class _Run:
    """One pass of the gate over one request: its mode, its time budget and its log line."""

    def __init__(self, deps: Deps, point: str, project_id: str, task_id: str, task: Mapping[str, Any],
                 *, keep: float = KEEP_SECONDS):
        self.deps = deps
        self.point = point
        self.project_id = project_id
        self.task_id = task_id
        self.task = task
        self.keep = keep
        self.spent = 0.0
        self.repo: Optional[str] = None
        self.entry: Optional[Mapping[str, Any]] = None
        self.no_entry = "repo_unresolved"  # why ``entry`` is None
        self.mode, self.stage = OBSERVE, sv.STAGE_A
        self.exempt_until: Optional[str] = None  # set: in work when the repository started to refuse (R5.2)
        self.claimed = False

    # -- time -------------------------------------------------------------

    def _left(self, share: Mapping[str, float]) -> float:
        return min(share[self.mode] - self.spent, self.deps.time_left() - self.keep)

    def call(self, seconds: float, fn: Callable[..., Any], *args: Any) -> Any:
        started = self.deps.clock()
        try:
            return _bounded(seconds, fn, *args)
        finally:
            self.spent += self.deps.clock() - started

    def read(self, fn: Callable[..., Any], *args: Any) -> Any:
        return self.call(self._left(READ_SECONDS), fn, *args)

    def write(self, steps: Sequence[Tuple[str, Callable[[], Tuple[int, Any]]]]) -> List[str]:
        """Run tracker writes in order, inside what is left of the budget. A write that fails is a log line,
        and it stops the ones after it, which build on it. Returns the names of those that were not stored."""
        done: Dict[str, bool] = {}
        stopped = threading.Event()

        def work() -> None:
            for name, step in steps:
                if stopped.is_set():
                    return
                status, _ = step()
                if status not in (200, 201):
                    raise ScopeUnavailable(f"{name}:{status}")
                done[name] = True

        try:
            self.call(self._left(TOTAL_SECONDS), work)
        except Exception as exc:  # noqa: BLE001
            stopped.set()
            reason = exc.reason if isinstance(exc, ScopeUnavailable) else type(exc).__name__
            logger.warning("[SCOPE] error=write_failed point=%s task=%s reason=%s", self.point, self.task_id, reason)
        return [name for name, _ in steps if name not in done]

    # -- mode, repository, caller -------------------------------------------

    def _mode_of(self, repo: str) -> Dict[str, Any]:
        seconds = min(MODE_SECONDS, TOTAL_SECONDS[self.mode] - self.spent)
        try:
            return self.call(seconds, scope_store.load_mode, self.deps.ddb, self.deps.components_table, repo,
                             self.task_id, self.task.get("closed_at"), self.deps.now())
        except Exception as exc:  # noqa: BLE001 -- an unreadable row reads as observe (R4.6)
            logger.warning("[SCOPE] error=mode_unreadable point=%s type=%s", self.point, type(exc).__name__)
            return {"mode": OBSERVE, "stage": sv.STAGE_A}

    def _take_mode(self, row: Mapping[str, Any]) -> None:
        self.mode, self.stage = str(row["mode"]), str(row["stage"])
        self.exempt_until = row.get("exempt_until")

    def exemption(self) -> Dict[str, str]:
        """What an answer says about a task that finishes without refusal."""
        return {"exempt_until": self.exempt_until} if self.exempt_until else {}

    def open(self, named: Optional[str], own: Callable[[], Tuple[Optional[str], Optional[str]]],
             entry: Optional[Mapping[str, Any]] = None) -> None:
        """Set the repository and read its mode row.

        ``named`` can come from the request (``transition_evidence.owner`` and ``.repo``). A name the code
        registry does not know has no mode row, and would read as observe. So for such a name the mode of the
        task's own repository counts when it is stricter: no field of a request switches the check off (R4.8).
        """
        if entry is not None:
            self.entry, self.repo = entry, str(entry["repo"])
            self._take_mode(self._mode_of(self.repo))
            return
        if not named:
            return
        self.repo = str(named)
        self._take_mode(self._mode_of(self.repo))
        if self.mode == OFF:
            return
        try:
            found = self.read(self.deps.repo_entry, self.repo)
        except Exception as exc:  # noqa: BLE001
            self.no_entry = f"registry_unreadable:{type(exc).__name__}"
            return
        if found is None:
            self.no_entry = "repo_not_registered"
            owner, name = self.read(own)
            other = f"{owner}/{name}" if owner and name else ""
            if other and other.lower() != self.repo.lower():
                row = self._mode_of(other)
                if _STRICTNESS[row["mode"]] > _STRICTNESS[self.mode]:
                    self._take_mode(row)
            return
        canonical = str(found["repo"])
        if canonical.lower() != self.repo.lower():  # a URL, or a name with .git: the row is under the plain name
            self._take_mode(self._mode_of(canonical))
        self.entry, self.repo = found, canonical

    def check_claim(self, provider: Any, sci: Any) -> bool:
        """Is this the valid session claim of ``provider``? (Contract section 9.) Unlike the service's own gate
        there is no pass for a provider that is not a session, nor for an old session."""
        provider = str(provider or "").strip()
        token_id = str(sci or "").strip()
        self.claimed = False
        if _SESSION_RE.match(provider) and _SCI_RE.match(token_id):
            token = self.read(self.deps.claim, token_id)
            self.claimed = bool(
                token
                and token.get("token_type") == "SCI"
                and not token.get("revoked")
                and _int(token.get("ttl")) > int(self.deps.now().timestamp())
                and token.get("session_id") == provider
            )
        return self.claimed

    # -- outcome --------------------------------------------------------------

    def without_verdict(self, code: str, **extra: Any) -> Dict[str, Any]:
        """The result for a code that no verdict produces."""
        return {
            "repo": self.repo.lower() if self.repo else None, "stage": self.stage, "codes": [code],
            "result": "unavailable" if code == sv.SCOPE_CHANGE_SET_UNAVAILABLE else "none", **extra,
        }

    def unavailable(self, exc: Exception, **extra: Any) -> Dict[str, Any]:
        reason = exc.reason if isinstance(exc, ScopeUnavailable) else f"internal:{type(exc).__name__}"
        return self.without_verdict(sv.SCOPE_CHANGE_SET_UNAVAILABLE, reason=reason, **extra)

    def decide(self, result: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
        """Log the result. Return the refusal, or None. The only place that makes one, and only in enforce."""
        codes = list(result.get("codes") or [])
        reason = f" reason={result['reason']}" if result.get("reason") else ""
        if self.exempt_until:
            reason += f" exempt_until={self.exempt_until}"
        logger.info(
            "[SCOPE] point=%s mode=%s stage=%s repo=%s task=%s result=%s would_refuse=%s codes=%s files=%s "
            "outside=%s unowned=%s%s",
            self.point, self.mode, self.stage, _word(self.repo).lower(), _word(self.task_id), result.get("result"),
            "true" if codes else "false", ",".join(codes) or "-", _count(result.get("files")),
            _count(result.get("outside")), _count(result.get("unowned")), reason,
        )
        if self.mode != ENFORCE or not codes:
            return None
        refused = sv.refusal(result, task_id=self.task_id, point=self.point)
        if result.get("says"):  # words for a case that scope_verdict.py does not know
            text, ways = result["says"]
            refused["message"] = f"{self.task_id} at {self.point}: {text} To clear it: {' Or: '.join(ways)}"
            refused["details"].update({"ways_to_clear": ways, **result.get("adds", {})})
        return _plain({"status": sv.HTTP_STATUS.get(refused["code"], 409), **refused})

    def answer(self, result: Mapping[str, Any]) -> Dict[str, Any]:
        """The ``scope`` key of an advance answer."""
        codes = list(result.get("codes") or [])
        detail = result.get("detail") or {}
        out = {
            "mode": self.mode, "stage": self.stage, "repo": self.repo, "point": self.point,
            "result": result.get("result"), "would_refuse": bool(codes), "codes": codes, **self.exemption(),
        }
        for name in ("files", "companions", "outside", "unowned", "owners", "idle", "reason"):
            if result.get(name) is not None:
                out[name] = result[name]
        if detail.get("outside_paths"):
            out["outside_paths"] = detail["outside_paths"][:sv.MAX_NAMED_PATHS]
        if codes:
            refused = sv.refusal(result, task_id=self.task_id, point=self.point)
            out["ways_to_clear"] = refused["details"]["ways_to_clear"]
        return _plain(out)

    # -- the change set ---------------------------------------------------------

    def judge(self, pinned: List[str], points: Callable[["_Github"], Tuple[str, List[Optional[str]]]], *,
              tightness: bool = False, elsewhere: Iterable[str] = ()) -> Dict[str, Any]:
        """The verdict on one change set, or the unavailable result.

        ``points(github)`` gives the head and the bases to try. None as a base lets the server find it
        (contract section 4).
        """
        try:
            left = self._left(READ_SECONDS)
            return self.call(left, self._judge, pinned, points, tightness, elsewhere, self.deps.clock() + left)
        except Exception as exc:  # noqa: BLE001 -- not judged is never a pass (R4.2)
            return self.unavailable(exc, pinned=pinned)

    def _judge(self, pinned: List[str], points: Callable[["_Github"], Tuple[str, List[Optional[str]]]],
               tightness: bool, elsewhere: Iterable[str], deadline: float) -> Dict[str, Any]:
        github = self.github(deadline)
        manifest = scope_store.load_manifest(self.deps.ddb, self.deps.components_table, github.repo)
        head, bases = points(github)
        change: Dict[str, Any] = {}
        for base in bases:
            change = github.change_set(head, base)
            if change["ahead_by"] > 0:
                break  # else this base already holds the head: the next one, if any, may not
        if tightness and not change["paths"] and not change["ahead_by"]:
            # every base holds the head, so only its last commit was read: that is not the whole pull request,
            # and no file in it does not make the merge an empty one
            raise ScopeUnavailable("pull:head_in_base")
        return sv.verdict(
            manifest, pinned, change["paths"], repo=github.repo, merge_base=change["merge_base"], head=change["head"],
            stage=self.stage, tightness=tightness, elsewhere=elsewhere,
        )

    def github(self, deadline: float) -> "_Github":
        if self.entry is None:
            raise ScopeUnavailable(self.no_entry)
        if self.entry.get("read_class") != "readable":
            raise ScopeUnavailable("repo_excluded")  # the server may not read this repository
        return _Github(self.deps, self.entry, deadline)


class _Github:
    """Reads of one registered repository, until ``deadline``."""

    def __init__(self, deps: Deps, entry: Mapping[str, Any], deadline: float):
        self.deps = deps
        self.repo = str(entry["repo"])
        self.default_ref = entry.get("default_ref") or None
        self.deadline = deadline

    def transport(self, path: str) -> Tuple[int, Any]:
        left = self.deadline - self.deps.clock()
        if left <= 0:
            raise ScopeUnavailable("budget_spent")
        return self.deps.github(self.repo, path, min(GITHUB_SECONDS, left))

    def get(self, path: str, what: str) -> Mapping[str, Any]:
        status, body = self.transport(f"/repos/{self.repo}{path}")
        if status != 200 or not isinstance(body, Mapping):
            raise ScopeUnavailable(f"{what}:{status}")
        return body

    def change_set(self, head: str, base: Optional[str] = None) -> Dict[str, Any]:
        return scope_store.read_change_set(
            self.transport, self.repo, head, default_ref=self.default_ref, base=base,
            deadline=self.deadline, clock=self.deps.clock,
        )

    def pull_points(self, pr_id: int) -> Tuple[str, List[Optional[str]]]:
        """The head of a merged pull request, and the base commits to try.

        The first parent of the merge commit is the base branch as it was when the pull request was merged, for a
        merge commit, a squash and a rebase alike. The pull request's own ``base.sha`` can be older than a base
        that was merged into the branch later, and would then blame the task for other people's files. It is used
        when the merge commit gives no usable parent.
        """
        pull = self.get(f"/pulls/{int(pr_id)}", "pull")
        head = str((pull.get("head") or {}).get("sha") or "")
        base = str((pull.get("base") or {}).get("sha") or "")
        merge = str(pull.get("merge_commit_sha") or "")
        if not _SHA_RE.match(head) or not _SHA_RE.match(base):
            raise ScopeUnavailable("pull:no_sha")
        bases: List[Optional[str]] = [base]
        if _SHA_RE.match(merge) and merge != head:  # equal: the branch itself became the base
            parents = self.get(f"/git/commits/{merge}", "merge_commit").get("parents") or []
            first = str((parents[0] or {}).get("sha") or "") if parents else ""
            if _SHA_RE.match(first) and first != base:
                bases.insert(0, first)
        return head, bases

    def files_at(self, commit_sha: str) -> Dict[str, Tuple[str, str]]:
        """path -> (mode, object sha) of every file of one commit."""
        tree_sha = str((self.get(f"/git/commits/{commit_sha}", "commit").get("tree") or {}).get("sha") or "")
        if not _SHA_RE.match(tree_sha):
            raise ScopeUnavailable("commit_tree:no_sha")
        tree = self.get(f"/git/trees/{tree_sha}?recursive=1", "tree")
        if tree.get("truncated") is not False or not isinstance(tree.get("tree"), list):
            raise ScopeUnavailable("tree:truncated")
        return {str(e["path"]): (str(e["mode"]), str(e["sha"])) for e in tree["tree"] if e.get("type") != "tree"}


def _fail_closed(run: _Run, body: Callable[[], Optional[Dict[str, Any]]]) -> Optional[Dict[str, Any]]:
    """``body()``, where an unexpected error is a refusal in enforce and a log line otherwise."""
    try:
        return body()
    except Exception as exc:  # noqa: BLE001
        return run.decide(run.unavailable(exc))


# ---------------------------------------------------------------------------
# checkout.task (0C, 0G)
# ---------------------------------------------------------------------------


@dataclass
class CheckoutState:
    run: _Run
    judged: bool  # the task's arc uses GitHub and the repository's mode is not off
    pinned: bool = False  # the list is on the task already
    refusal: Optional[Dict[str, Any]] = None
    claims: Optional[List[Dict[str, Any]]] = None


def _component_claims(deps: Deps, component_ids: List[str]) -> List[Dict[str, Any]]:
    out = []
    for cid in component_ids:
        resp = deps.ddb.get_item(
            TableName=deps.components_table, Key={"component_id": {"S": cid}}, ProjectionExpression="ownership_claims",
        )
        stored = ((resp.get("Item") or {}).get("ownership_claims") or {}).get("L") or []
        out.append({"component_id": cid, "claims": [str(c["S"]) for c in stored if c.get("S")]})
    return out


def checkout_before(deps: Deps, project_id: str, task_id: str, task: Mapping[str, Any], components: Any,
                    provider: str, sci: Any) -> CheckoutState:
    """Before the checkout lock is written: may this list be pinned?

    In enforce the pin itself is written here too, and a checkout whose pin the tracker did not take is refused
    while there is nothing to undo. Else a task would be held with the list of an earlier checkout, and be judged
    against that. In observe nothing is written here.
    """
    run = _Run(deps, CHECKOUT, project_id, task_id, task)
    pinned = _ids(components)
    state = CheckoutState(run, judged=False)

    def check() -> Optional[Dict[str, Any]]:
        # first the claim, on its own: the pin needs it, and needs nothing that follows
        unread: Optional[Exception] = None
        try:
            run.check_claim(provider, sci)
        except Exception as exc:  # noqa: BLE001
            unread = exc
        if not deps.uses_github(task.get("transition_type")):
            return None  # nothing of this task is ever judged: no claim, no pin, and no refusal
        owner, name = run.read(deps.task_repo, task, project_id)
        run.open(f"{owner}/{name}" if owner and name else None, lambda: (owner, name))
        if run.mode == OFF:
            return None
        state.judged = True
        if unread is not None:
            return run.decide(run.unavailable(unread, pinned=pinned))
        if not run.claimed:
            return run.decide(run.without_verdict(sv.SCOPE_CLAIM_REQUIRED, pinned=pinned))
        try:
            state.claims = run.read(_component_claims, deps, pinned)
        except Exception as exc:  # noqa: BLE001 -- the verdicts later on still hold; an unread claim refuses nothing
            logger.warning("[SCOPE] error=claims_unreadable point=%s task=%s type=%s", CHECKOUT, task_id, type(exc).__name__)
        if state.claims is not None and not any(c["claims"] for c in state.claims):
            return run.decide(run.without_verdict(sv.SCOPE_NO_CLAIMS, pinned=pinned))
        # a task that is held already: the tracker refuses this checkout, so its pin stays as it is
        if run.mode == ENFORCE and pinned != _ids(task.get("checkout_components")) and not task.get("active_agent_session"):
            step = ("checkout_components", lambda: deps.set_field(project_id, task_id, "checkout_components", pinned, provider))
            if run.write([step]):
                return run.decide(run.without_verdict(sv.SCOPE_NOT_PINNED, pinned=pinned, reason="pin_not_stored", says=(
                    "The task's component list could not be stored, and without it a later step would be judged "
                    "against an older list. The task was not checked out.",
                    ["Check the task out again."],
                )))
            state.pinned = True
        return run.decide({"result": "pass", "codes": []}) if state.claims is not None else None

    state.refusal = _fail_closed(run, check)
    return state


def checkout_after(deps: Deps, state: Optional[CheckoutState], project_id: str, task_id: str,
                   task: Mapping[str, Any], components: Any, provider: str) -> Optional[Dict[str, Any]]:
    """After the checkout stands: pin the list, count a correction, clear a latch. Returns the ``scope`` key."""
    if state is None:
        return None
    run = state.run
    pinned, before = _ids(components), _ids(task.get("checkout_components"))
    missing: List[str] = []
    if run.claimed:
        steps: List[Tuple[str, Callable[[], Tuple[int, Any]]]] = []

        def put(name: str, value: Any) -> None:
            steps.append((name, lambda: deps.set_field(project_id, task_id, name, value, provider)))

        if pinned != before and not state.pinned:
            put("checkout_components", pinned)
        if _held_latch(task):
            put("scope_latch", None)
        if before and pinned != before:
            count = _int(task.get("scope_corrections")) + 1
            put("scope_corrections", count)
            text = (
                f"[SCOPE] scope correction {count}: this checkout pins {', '.join(pinned) or 'no component'}; "
                f"the one before pinned {', '.join(before)}."
            )
            steps.append(("worklog", lambda: deps.log(project_id, task_id, text, provider)))
        if steps:
            missing = run.write(steps)
    if not state.judged:
        return None
    return _plain({"mode": run.mode, "stage": run.stage, "repo": run.repo, "components": state.claims,
                   **run.exemption(), **_not_stored(run, missing)})


def _not_stored(run: _Run, missing: List[str]) -> Dict[str, Any]:
    """What an answer says about writes the tracker did not take. In observe that is a log line only."""
    return {"not_stored": missing} if missing and run.mode == ENFORCE else {}


# ---------------------------------------------------------------------------
# checkout.advance: the latch, committed and merged-main (0D, 0E, 0G)
# ---------------------------------------------------------------------------


def latch_refusal(deps: Deps, project_id: str, task_id: str, task: Mapping[str, Any], point: str,
                  transition_evidence: Any = None) -> Optional[Dict[str, Any]]:
    """The SCOPE_LATCHED refusal, or None. ``committed`` with another commit is the way out, so it passes."""
    held = _held_latch(task)
    if held is None:
        return None
    if point == COMMITTED:
        given = transition_evidence.get("commit_sha") if isinstance(transition_evidence, Mapping) else None
        sha = str(given or "").strip().lower()
        if _SHA_RE.match(sha) and sha != str(held.get("head") or "").lower():
            return None
    run = _Run(deps, point, project_id, task_id, task)
    run.repo = str(held.get("repo") or "") or None
    if run.repo:
        run._take_mode(run._mode_of(run.repo))
    if run.mode == OFF:
        return None
    return run.decide(run.without_verdict(sv.SCOPE_LATCHED, latch=held, pinned=_ids(task.get("checkout_components"))))


@dataclass
class AdvanceState:
    run: _Run
    result: Optional[Dict[str, Any]] = None  # None: the mode is off, nothing was judged
    refusal: Optional[Dict[str, Any]] = None


def judge_advance(deps: Deps, point: str, project_id: str, task_id: str, task: Mapping[str, Any], provider: str,
                  sci: Any, repo: str, *, commit_sha: str = "", pr_id: int = 0, train: Optional[Mapping[str, Any]] = None,
                  by_server: bool = False) -> AdvanceState:
    """The verdict at ``committed`` (one commit) or ``merged-main`` (one merged pull request, with tightness).

    ``train`` (ENC-TSK-V51): the merged pull request is a train's, so this task answers for its own commit only, and the
    head was judged against all tasks before the merge. ``by_server``: the server itself moves the task; there is no
    holder whose claim could be checked, and a refusal leaves no latch."""
    run = _Run(deps, point, project_id, task_id, task)
    state = AdvanceState(run)
    pinned = _ids(task.get("checkout_components"))

    def check() -> Optional[Dict[str, Any]]:
        run.open(repo, lambda: deps.task_repo(task, project_id))
        if run.mode == OFF:
            return None
        holder = str(task.get("active_agent_session_id") or "") if task.get("active_agent_session") else ""
        if not by_server and not (provider and provider == holder and run.check_claim(provider, sci)):
            state.result = run.without_verdict(sv.SCOPE_CLAIM_REQUIRED, pinned=pinned)
        elif not pinned:
            state.result = run.without_verdict(sv.SCOPE_NOT_PINNED)
        elif point == MERGED:
            state.result = run.judge(
                pinned, _lane_points(train, task_id) if train else lambda github: github.pull_points(pr_id), tightness=True,
                elsewhere=_owners_elsewhere(task, run.repo),
            )
        else:
            state.result = run.judge(pinned, lambda _: (commit_sha.strip().lower(), [None]))
        return run.decide(state.result)

    state.refusal = _fail_closed(run, check)
    if state.refusal and state.result and state.result.get("result") == "fail" and not by_server:
        # The refusal does not rest on the latch: without it the same change is judged, and refused, again.
        held = sv.latch(state.result, point=point, at=_stamp(deps))
        missing = run.write([("scope_latch", lambda: deps.set_field(project_id, task_id, "scope_latch", held, provider))])
        state.refusal["details"].update(_not_stored(run, missing))
    return state


def _lane_points(train: Mapping[str, Any], task_id: str) -> Callable[["_Github"], Tuple[str, List[Optional[str]]]]:
    """One task's own commit, against the commit the train was built on."""
    def points(_: "_Github") -> Tuple[str, List[Optional[str]]]:
        commits = [str(lane["commit_sha"]) for lane in train["lanes"] if lane["task_id"] == task_id]
        if len(commits) != 1:
            raise ScopeUnavailable("train:no_lane")
        return commits[0], [str(train["base_sha"])]

    return points


def _judge_head_of(run: _Run, train: Mapping[str, Any]) -> Dict[str, Any]:
    """A train's head against the components of all its tasks together. A task that was in work when the repository started
    to refuse (R5.2) takes the whole train along: what it brought cannot be told from the rest."""
    pinned: set = set()
    for lane in train["lanes"]:
        status, task = run.read(run.deps.get_task, lane["project_id"], lane["task_id"])
        if status != 200 or not isinstance(task, Mapping):
            raise ScopeUnavailable(f"task:{status}")
        own = _ids(task.get("checkout_components"))
        if not own:
            return run.without_verdict(sv.SCOPE_NOT_PINNED, not_pinned=lane["task_id"])
        pinned.update(own)
        if run.mode == ENFORCE and not run.exempt_until:
            row = scope_store.load_mode(run.deps.ddb, run.deps.components_table, run.repo, lane["task_id"], task.get("closed_at"), run.deps.now())
            if row.get("exempt_until"):
                run._take_mode(row)
    return run.judge(sorted(pinned), lambda _: (str(train["head_sha"]), [str(train["base_sha"])]))


def train_head_refusal(deps: Deps, train: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """The refusal of a train's head before it merges, or None (ENC-TSK-V51)."""
    run = _Run(deps, TRAIN_HEAD, "", str(train["train_id"]), {})

    def check() -> Optional[Dict[str, Any]]:
        run.open(str(train["repo"]), lambda: (None, None))
        return None if run.mode == OFF else run.decide(_judge_head_of(run, train))

    return _fail_closed(run, check)


def _owners_elsewhere(task: Mapping[str, Any], repo: Optional[str]) -> List[str]:
    """Components that own changed paths of this task in another repository, from its stored verdicts."""
    stored = task.get("scope_evidence")
    here = f"{str(repo).lower()}|"
    found = set()
    for key, value in (stored.items() if isinstance(stored, Mapping) else ()):
        if not str(key).startswith(here) and isinstance(value, Mapping) and isinstance(value.get("owners"), Mapping):
            found.update(str(owner) for owner in value["owners"])
    return sorted(found)


def _stamp(deps: Deps) -> str:
    return deps.now().strftime("%Y-%m-%dT%H:%M:%SZ")


def settle_advance(deps: Deps, state: Optional[AdvanceState], project_id: str, task_id: str,
                   task: Mapping[str, Any], provider: str) -> Optional[Dict[str, Any]]:
    """After the tracker accepted the move: store the evidence; a pass at ``committed`` clears a latch.
    Returns the ``scope`` key. A move that was refused stores nothing."""
    if state is None or state.result is None:
        return None
    run, result = state.run, state.result
    missing: List[str] = []
    if result.get("result") in ("pass", "fail"):
        stored = task.get("scope_evidence")
        evidence = dict(stored) if isinstance(stored, Mapping) else {}
        evidence[sv.evidence_key(run.repo, run.point)] = sv.evidence(
            result, point=run.point, mode=run.mode, computed_at=_stamp(deps),
        )
        evidence = _plain(evidence)
        steps = [("scope_evidence", lambda: deps.set_field(project_id, task_id, "scope_evidence", evidence, provider))]
        if run.point == COMMITTED and result["result"] == "pass" and _held_latch(task):
            # first, because it stands in the way of the next advance
            steps.insert(0, ("scope_latch", lambda: deps.set_field(project_id, task_id, "scope_latch", None, provider)))
        missing = run.write(steps)
    return {**run.answer(result), **_not_stored(run, missing)}


# ---------------------------------------------------------------------------
# checkout.advance to closed: documentation components of another project (I7, AT-10)
# ---------------------------------------------------------------------------


def _foreign_documentation(deps: Deps, component_ids: List[str], project_id: str) -> List[Dict[str, str]]:
    """The documentation-class components among these that belong to another project. The tracker's rule: a row
    that is missing or names no project is not foreign."""
    out = []
    for cid in component_ids:
        resp = deps.ddb.get_item(
            TableName=deps.components_table, Key={"component_id": {"S": cid}},
            ProjectionExpression="project_id, component_class, required_transition_type, transition_type",
        )
        row = {name: value.get("S") for name, value in (resp.get("Item") or {}).items()}
        owner = str(row.get("project_id") or "").strip().lower()
        if owner and owner != project_id.strip().lower() and ownership_class(row) == "documentation":
            out.append({"component_id": cid, "project_id": owner})
    return out


def close_refusal(deps: Deps, project_id: str, task_id: str, task: Mapping[str, Any],
                  components: Any) -> Optional[Dict[str, Any]]:
    """The DOCUMENTATION_COMPONENT_FOREIGN refusal of a close, or None. Every arc, ``no_code`` included.

    There is no repository here, so the mode is that of the row ``ownership-mode#*``. A read that fails refuses
    nothing, in enforce too.
    """
    run = _Run(deps, CLOSED, project_id, task_id, task)
    run.repo = scope_store.NO_REPO
    run._take_mode(run._mode_of(run.repo))
    if run.mode == OFF:
        return None
    pinned = _ids(task.get("checkout_components"))
    try:
        foreign = run.read(_foreign_documentation, deps, sorted({*_ids(components), *pinned}), project_id)
    except Exception as exc:  # noqa: BLE001
        logger.warning("[SCOPE] error=components_unreadable point=%s task=%s type=%s", CLOSED, task_id, type(exc).__name__)
        return None
    if not foreign:
        return run.decide({"result": "pass", "codes": []})
    named = ", ".join(f"{c['component_id']} (of project {c['project_id']})" for c in foreign)
    return run.decide({
        **run.without_verdict(DOCUMENTATION_FOREIGN, pinned=pinned), "result": "fail",
        "reason": ",".join(_word(c["component_id"]) for c in foreign),
        "says": (
            f"A documentation component serves only the tasks of its own project, and this task of project "
            f"{project_id} names {named}.",
            ["While you hold the task, set its components (tracker.set, field components) to the ones that did the "
             "work, for documentation this project's own documentation component. Then release the task and check it "
             "out again, which pins the new list and leaves the status as it is, and close it. A project without a "
             "documentation component needs one first: component.propose, which io approves."],
        ),
        "adds": {"components": foreign},
    })


# ---------------------------------------------------------------------------
# The pull request gate (0F, server side)
# ---------------------------------------------------------------------------


def commit_in_head(deps: Deps, token: Mapping[str, Any], query: Any) -> Optional[Dict[str, Any]]:
    """``commit_sha`` and ``in_head`` of the same answer (ENC-TSK-V51, BRD DOC-90586B972525 3.5.2): the commit the id stands
    for, and whether the head contains it. ``in_head`` is None when that could not be read: only false is a no."""
    query = query if isinstance(query, Mapping) else {}
    repo, head = (str(query.get(k) or "").strip() for k in ("repo", "head"))
    if not repo or not head:
        return None
    commit = str(token.get("commit_sha") or "")
    if not commit:  # an id from before this field: the task's commit, while the id is still the task's
        status, task = _bounded(GITHUB_SECONDS, deps.get_task, str(token.get("project_id") or ""), str(token.get("task_id") or ""))
        if status == 200 and isinstance(task, Mapping) and task.get("commit_complete_id") == token.get("token_id"):
            commit = str(task.get("commit_sha") or "").lower()
    out: Dict[str, Any] = {"commit_sha": commit or None, "in_head": None}
    if not _SHA_RE.match(commit) or not _SHA_RE.match(head.lower()):
        return out
    if commit == head.lower():
        return {**out, "in_head": True}
    try:
        entry = _bounded(MODE_SECONDS, deps.repo_entry, repo)
        if entry and entry.get("read_class") == "readable":
            status, body = _bounded(GITHUB_SECONDS, deps.github, str(entry["repo"]), f"/repos/{entry['repo']}/compare/{commit}...{head.lower()}?per_page=1", GITHUB_SECONDS)
            if status == 200 and isinstance(body, Mapping) and body.get("status"):
                out["in_head"] = body["status"] in ("ahead", "identical")
            elif status == 404:
                out["in_head"] = False
    except Exception as exc:  # noqa: BLE001 -- not read is not a no
        logger.warning("[SCOPE] error=in_head_unread type=%s", type(exc).__name__)
    return out


def validate_commit_complete(deps: Deps, token: Mapping[str, Any], query: Any,
                             train: Optional[Mapping[str, Any]] = None) -> Optional[Dict[str, Any]]:
    """The ``scope`` key of GET /validate/commit-complete/{cci}, when the query names ``repo`` and ``head``.
    ``base`` is the pull request's base branch or base commit. Reads only.

    ``train`` (ENC-TSK-V51): the head is a train's. The task's own commit is judged against its components, and when
    that passes, the head against the components of all its tasks."""
    query = query if isinstance(query, Mapping) else {}
    repo, head, base = (str(query.get(k) or "").strip() for k in ("repo", "head", "base"))
    if not repo or not head:
        return None
    project_id, task_id = str(token.get("project_id") or ""), str(token.get("task_id") or "")
    run = _Run(deps, PR_GATE, project_id, task_id, {}, keep=2.0)
    task: Dict[str, Any] = {}
    result: Dict[str, Any] = {}
    try:
        status, found = run.read(deps.get_task, project_id, task_id)
        run.task = task = found if status == 200 and isinstance(found, dict) else {}
        run.open(repo, lambda: deps.task_repo(task, project_id))
        if run.mode == OFF:
            result = {"result": "none", "codes": []}
        elif not task:
            result = run.unavailable(ScopeUnavailable(f"task:{status}"))
        elif not _ids(task.get("checkout_components")):
            result = run.without_verdict(sv.SCOPE_NOT_PINNED)
        elif train:
            result = run.judge(_ids(task["checkout_components"]), _lane_points(train, task_id))
            if not result.get("codes"):
                result = _judge_head_of(run, train)
            result["train_id"] = train["train_id"]
        else:
            result = run.judge(_ids(task["checkout_components"]), lambda _: (head.lower(), [base or None]))
    except Exception as exc:  # noqa: BLE001 -- said in the answer; the gate reads ``would_refuse``
        result = run.unavailable(exc)
    run.decide(result)
    refused = sv.refusal(result, task_id=task_id, point=PR_GATE)
    out = {**result, "mode": run.mode, "stage": run.stage, "would_refuse": bool(refused), **run.exemption()}
    if out.get("detail"):
        out["detail"] = {kind: paths[:MAX_DETAIL_PATHS] for kind, paths in out["detail"].items()}
    if refused:
        out["message"] = refused["message"]
    return _plain(out)


# ---------------------------------------------------------------------------
# github.commit.create (0D): AT-6
# ---------------------------------------------------------------------------


#: What a path is after a commit: None when it is gone, else (mode, git blob sha); the mode is None when not named.
After = Mapping[str, Optional[Tuple[Optional[str], str]]]


def commit_refusal(deps: Deps, project_id: str, task_id: str, task: Mapping[str, Any], entry: Mapping[str, Any],
                   base_sha: str, after: Callable[[], After]) -> Optional[Dict[str, Any]]:
    """The refusal for one desk commit, or None. Called before anything is written to GitHub.

    ``after()`` is what each path of the commit becomes. A path outside scope is allowed when that is what the path
    is at the merge base: the operation takes a stray change back out.

    The desk has checked the caller's claim and checkout already (``desk_writes.check_caller``, no pass for an
    old session). A latch does not close this door: it is how a session without git repairs its branch.
    """
    run = _Run(deps, DESK_COMMIT, project_id, task_id, task, keep=KEEP_SECONDS_DESK_COMMIT)
    pinned = _ids(task.get("checkout_components"))

    def check() -> Optional[Dict[str, Any]]:
        run.open(None, lambda: (None, None), entry=entry)
        if run.mode == OFF:
            return None
        if not pinned:
            return run.decide(run.without_verdict(sv.SCOPE_NOT_PINNED))
        left = run._left(READ_SECONDS)
        try:
            result = run.call(left, _judge_commit, run, pinned, base_sha, after(), deps.clock() + left)
        except Exception as exc:  # noqa: BLE001
            result = run.unavailable(exc, pinned=pinned)
        return run.decide(result)

    return _fail_closed(run, check)


def _judge_commit(run: _Run, pinned: List[str], base_sha: str, after: After, deadline: float) -> Dict[str, Any]:
    github = run.github(deadline)
    manifest = scope_store.load_manifest(run.deps.ddb, run.deps.components_table, github.repo)

    def verdict(paths: Iterable[str], merge_base: Optional[str]) -> Dict[str, Any]:
        return sv.verdict(manifest, pinned, paths, repo=github.repo, merge_base=merge_base, head=base_sha, stage=run.stage)

    first = verdict(after, None)
    if not first["codes"]:
        return first
    detail = first["detail"]
    strays = {o["path"] for o in detail["outside_paths"]} | set(detail["unowned_paths"])
    change = github.change_set(base_sha)
    # a branch with no commit of its own yet: base_sha is the merge base itself
    merge_base = change["merge_base"] if change["ahead_by"] else change["head"]
    at_base = github.files_at(merge_base)

    def restores(path: str) -> bool:
        new, old = after[path], at_base.get(path)
        if new is None or old is None:
            return new is None and old is None
        return new[1] == old[1] and new[0] in (None, old[0])

    return verdict([p for p in after if p not in strays or not restores(p)], merge_base)
