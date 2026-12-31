"""ENC-TSK-U27-0C to 0G, 0J, 0K: scope_gate.py and the one rule above all others (contract DOC-BAB9E188BDBD section 2).

This file has the shared world of the three u27 checkout test files and the proof of the observe mode: a whole task
journey gives the same answers with the scope gate and without it, when each dependency of the gate works, raises or
hangs. The world is the real ``lambda_handler`` over three fakes: a tracker, DynamoDB tables and a git repository with
pull requests. No AWS, no network.

Run: python3 -m pytest test_scope_gate_u27.py -q
"""

from __future__ import annotations

import dataclasses
import hashlib
import importlib.util
import io
import json
import logging
import os
import re
import sys
import threading
import time
import urllib.error
from urllib.parse import unquote

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "shared_layer", "python"))
os.environ.setdefault("AWS_DEFAULT_REGION", "us-west-2")

import scope_gate as sg  # noqa: E402
import scope_store  # noqa: E402
import scope_verdict as sv  # noqa: E402
import component_ownership as co  # noqa: E402  (on sys.path once the modules are imported)
from test_desk_commit_t66_0o import Git  # noqa: E402

_SPEC = importlib.util.spec_from_file_location("checkout_service_u27", os.path.join(HERE, "lambda_function.py"))
lf = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = lf
_SPEC.loader.exec_module(lf)

REPO = "example-org/example-repo"
OTHER = "example-org/other-repo"
PROJECT = "proj"
TASK = "PRJ-TSK-1"
SES, SCI = "ENC-SES-TST", "SCI-" + "a" * 32
BRANCH = "agent/prj-tsk-1-work"
MERGED_AT = "2026-12-24T12:00:00Z"
SCOPE_FIELDS = ("checkout_components", "scope_evidence", "scope_latch", "scope_corrections")

COMPONENTS = {
    "comp-a": ("code", [f"{REPO}:a/**"]),
    "comp-b": ("code", [f"{REPO}:b/**"]),
    "comp-strict": ("external_deploy", [f"{REPO}:strict/**"]),
    "comp-docs": ("documentation", [f"{REPO}:docs/**"]),
    "comp-bare": ("code", []),
    "comp-far": ("code", [f"{OTHER}:far/**"]),
    "comp-their-docs": ("documentation", [], {"project_id": "other"}),
    "comp-their-meta": ("no_code", [], {"project_id": "other", "component_class": "meta"}),  # the class in its older form
}
COMPANIONS = ["shared/dictionary.json"]


# ---------------------------------------------------------------------------
# The fakes
# ---------------------------------------------------------------------------


class Tables:
    """DynamoDB with the calls the service makes. ``fail`` maps a predicate name to a callable run before the read."""

    def __init__(self):
        self.rows = {}
        self.before = None

    def put(self, table, key, item):
        from boto3.dynamodb.types import TypeSerializer

        self.rows[(table, key)] = {k: TypeSerializer().serialize(v) for k, v in item.items()}

    def get_item(self, TableName, Key, **_):
        key = next(iter(Key.values()))["S"]
        if self.before:
            self.before(TableName, key)
        item = self.rows.get((TableName, key))
        return {"Item": dict(item)} if item else {}

    def scan(self, TableName, **_):
        if self.before:
            self.before(TableName, "scan")
        return {"Items": [dict(v) for (t, _), v in self.rows.items() if t == TableName]}

    def put_item(self, TableName, Item, **_):
        self.rows[(TableName, Item["pk"]["S"])] = Item

    def delete_item(self, TableName, Key, **_):
        self.rows.pop((TableName, next(iter(Key.values()))["S"]), None)

    def update_item(self, **_):
        return {}


class Hub(Git):
    """The desk tests' git repository, with git's own blob ids, a compare like GitHub's, and pull requests."""

    def __init__(self):
        super().__init__(default_branch="main")
        self.order, self.pulls, self.truncated = {}, {}, False

    def blob(self, data):
        raw = data if isinstance(data, bytes) else data.encode()
        sha = hashlib.sha1(b"blob %d\0" % len(raw) + raw).hexdigest()
        self.blobs[sha] = raw
        return sha

    def commit(self, files, parents=(), message="m", branch=None):
        sha = super().commit(files, parents, message, branch)
        self.order[sha] = len(self.order)
        return sha

    def change(self, parent, changes, branch=None, *more_parents):
        files = {p: (m, c) for p, (m, c) in self.files_of(parent).items()}
        for path, content in changes.items():
            if content is None:
                files.pop(path)
            else:
                files[path] = ("100644", content)
        return self.commit(files, (parent, *more_parents), branch=branch)

    def compare(self, base, head, qs):
        base_sha, head_sha = self.refs.get(unquote(base), base), self.refs.get(head, head)
        if base_sha not in self.commits or head_sha not in self.commits:
            return 404, {"message": "Not Found"}
        ours, theirs = self.ancestors(head_sha), self.ancestors(base_sha)
        merge_base = max(ours & theirs, key=self.order.get)
        ahead, behind = len(ours - theirs), len(theirs - ours)
        a, b = self.files_of(merge_base), self.files_of(head_sha)
        files = [{"filename": p, "status": "added" if p not in a else "removed" if p not in b else "modified"}
                 for p in sorted(set(a) | set(b)) if a.get(p) != b.get(p)]
        page = int((re.search(r"[?&]page=(\d+)", qs) or [0, 1])[1])
        return 200, {
            "status": "diverged" if ahead and behind else "ahead" if ahead else "behind" if behind else "identical",
            "ahead_by": ahead, "behind_by": behind, "merge_base_commit": {"sha": merge_base},
            "files": files[(page - 1) * 300: page * 300],
        }

    def handle(self, method, path, body):
        route = re.sub(r"^/repos/[^/]+/[^/]+", "", path)
        m = re.match(r"^/git/trees/([0-9a-f]{40})\?recursive=1$", route)
        if m:
            root, _ = self.dirs[m.group(1)]
            entries = [{"path": p, "mode": mode, "type": "blob", "sha": blob} for p, (mode, blob) in self.snaps[root].items()]
            return 200, {"tree": entries, "truncated": self.truncated}
        m = re.match(r"^/commits/([0-9a-f]{40})$", route)
        if m:
            commit = self.commits.get(m.group(1))
            return (200, {"sha": m.group(1), "parents": [{"sha": p} for p in commit["parents"]]}) if commit else (404, {})
        m = re.match(r"^/pulls/(\d+)$", route)
        if m and method == "GET":
            pull = self.pulls.get(int(m.group(1)))
            return (200, pull) if pull else (404, {})
        m = re.match(r"^/pulls/(\d+)/commits", route)
        if m:
            return 200, [{"sha": self.pulls[int(m.group(1))]["head"]["sha"]}]
        return super().handle(method, path, body)


class World:
    """One task of one project, and everything the service reaches from it."""

    def __init__(self, monkeypatch, mode=None, stage="A", components=("comp-a",), transition_type="github_pr_deploy", **task):
        self.patch = monkeypatch
        self.tables, self.hub = Tables(), Hub()
        self.calls, self.patches, self.worklog = [], [], []
        self.refuse_fields = set()  # tracker fields whose write answers 400
        self.tokens = 0
        self.task = {"item_id": TASK, "project_id": PROJECT, "status": "open", "transition_type": transition_type,
                     "components": list(components), "active_agent_session": False, "history": [], **task}
        self.registry(COMPONENTS)
        self.tables.put("projects", PROJECT, {"project_id": PROJECT, "repo": REPO, "code_repos": [
            {"repo": REPO, "read_class": "readable", "write": True, "default_ref": "v4/main", "merge_mark": "io_word"},
            {"repo": OTHER, "read_class": "readable", "write": True},
            {"repo": "example-org/secret", "read_class": "excluded", "write": False},
        ]})
        self.tables.put("agent-sessions", SES, {"session_id": SES, "status": "claimed", "created_at": "2026-12-24T00:00:00Z"})
        self.claim(SCI, SES)
        if mode:
            self.mode(mode, stage)
        self.start = self.hub.commit({"a/one.py": ("100644", "a1"), "b/two.py": ("100644", "b1"), "docs/d.md": ("100644", "d"),
                                      "loose.txt": ("100644", "l")}, branch="main")
        self.tip = self.hub.change(self.start, {"b/two.py": "b2"}, "v4/main")
        self.wire()

    # -- setting up -----------------------------------------------------------

    def registry(self, components, repo=REPO):
        rows = [{"component_id": cid, "lifecycle_status": "active", "category": "x", "required_transition_type": kind,
                 "ownership_claims": claims, "project_id": PROJECT, **(more[0] if more else {})}
                for cid, (kind, claims, *more) in components.items()]
        for row in rows:
            self.tables.put("component-registry", row["component_id"], row)
        for name in (REPO, OTHER):
            self.tables.put("component-registry", co.manifest_key(name),
                            co.compile_manifest(name, rows, COMPANIONS if name == REPO else []))

    def mode(self, mode, stage="A", repo=REPO, **more):
        self.tables.put("component-registry", scope_store.mode_key(repo),
                        {"component_id": scope_store.mode_key(repo), "record_kind": "scope_mode", "repo": repo,
                         "mode": mode, "stage": stage, "version": 1, **more})

    def claim(self, sci, session, **over):
        self.tables.put("enceladus-checkout-tokens", sci,
                        {"pk": sci, "token_type": "SCI", "session_id": session, "revoked": False,
                         "ttl": int(time.time()) + 3600, **over})

    def wire(self):
        p = self.patch
        p.setattr(lf, "_ddb", self.tables)
        p.setattr(lf, "_scope_ddb", self.tables)
        p.setattr(lf, "GITHUB_APP_ID", "1")
        p.setattr(lf, "GITHUB_INSTALLATION_ID", "2")
        p.setattr(lf, "DELIVERY_LEASE_REPOS", frozenset({"example-org/leased"}))
        p.setattr(lf, "DELIVERY_LEASE_API_BASE", "https://coord.example")
        p.setattr(lf, "_INTERNAL_API_KEYS", ("test-key",))
        p.setattr(lf, "_tracker_request", self.tracker)
        p.setattr(lf, "_shared_github_request", self.github)
        p.setattr(lf, "_generate_token", self.token)
        p.setattr(lf, "_closed_documentation_evidence_doc_ids", lambda *_a: set())
        p.setattr(lf, "_get_document_metadata", lambda _doc: (200, {"updated_at": "2026-12-24T12:00:00Z"}))
        p.setattr(lf, "_desk_lease", lambda repo, session: {"allowed": True, "reason": "ok", "lease": {"repo": repo, "session_id": session}})

    # -- the fakes the service calls --------------------------------------------

    def token(self, kind):
        self.tokens += 1
        return f"{kind}-{self.tokens:032x}"

    def github(self, _config, method, path, *, body=None, timeout=None, scope=None, **_):
        self.calls.append({"method": method, "path": path, "scope": scope, "timeout": timeout})
        return self.hub.handle(method, path, body)

    def github_writes(self):
        return [c for c in self.calls if c["method"] != "GET"]

    def tracker(self, method, path, payload=None):
        payload = payload or {}
        action = path.rsplit("/", 1)[-1]
        if method == "GET":
            return (200, {"success": True, "record": json.loads(json.dumps(self.task))}) if TASK in path else (404, {})
        if action == "checkout":
            self.task["active_agent_session"] = method == "POST"
            self.task["active_agent_session_id"] = payload.get("provider", "") if method == "POST" else ""
            return 200, {"success": True}
        if action == "log":
            self.worklog.append(payload["description"])
            return 200, {"success": True}
        field, value = payload["field"], payload["value"]
        if field in self.refuse_fields:
            return 400, {"error": "RESERVED_FIELD"}
        self.patches.append((field, value))
        self.task[field] = json.loads(json.dumps(value))
        if field == "status" and (payload.get("transition_evidence") or {}).get("commit_sha"):
            self.task["commit_sha"] = payload["transition_evidence"]["commit_sha"]
        return 200, {"success": True}

    # -- requests -----------------------------------------------------------------

    def call(self, method, path, body=None, query=None):
        event = {"requestContext": {"http": {"method": method, "path": f"/api/v1/checkout{path}"}},
                 "headers": {"x-coordination-internal-key": "test-key"}, "body": json.dumps(body) if body is not None else None}
        if query is not None:
            event["queryStringParameters"] = query
        answer = lf.lambda_handler(event, None)
        return answer["statusCode"], json.loads(answer["body"])

    def act(self, action, body, method="POST"):
        return self.call(method, f"/{PROJECT}/task/{TASK}/{action}", body)

    def checkout(self, *components, provider=SES, sci=SCI, **over):
        if components:
            self.task["components"] = list(components)
        return self.act("checkout", {"active_agent_session_id": provider, "sci": sci, **over})

    def advance(self, status, provider=SES, sci=SCI, **over):
        return self.act("advance", {"target_status": status, "provider": provider, "sci": sci, **over})

    def committed(self, sha, evidence=(), **over):
        return self.advance("committed", transition_evidence={"commit_sha": sha, **dict(evidence)}, **over)

    def desk(self, files=None, **over):
        body = {"provider": SES, "sci": SCI, "branch": BRANCH, "base_sha": self.hub.refs.get(BRANCH, self.tip), "message": "m"}
        return self.act("commit_create", {**body, **({"files": files} if files else {}), **over})

    def push(self, changes, parent=None, branch=BRANCH):
        """A commit made with plain git: the service never sees it before it is judged."""
        return self.hub.change(parent or self.hub.refs.get(branch, self.tip), changes, branch)

    def merge(self, number, head=None, base="v4/main", how="merge", base_sha=None):
        """GitHub merges a pull request."""
        head, onto = head or self.hub.refs[BRANCH], self.hub.refs[base]
        merged = {**self.hub.files_of(onto)}
        fork = max(self.hub.ancestors(head) & self.hub.ancestors(onto), key=self.hub.order.get)
        before, after = self.hub.files_of(fork), self.hub.files_of(head)
        for path in set(before) | set(after):
            if before.get(path) != after.get(path):
                merged.pop(path, None) if path not in after else merged.__setitem__(path, after[path])
        commit = self.hub.commit(merged, (onto, head) if how == "merge" else (onto,), branch=base)
        self.hub.pulls[number] = {
            "number": number, "merged_at": MERGED_AT, "commits": 1, "merge_commit_sha": commit,
            "head": {"sha": head, "ref": BRANCH}, "base": {"sha": base_sha or onto, "ref": base},
        }
        return commit

    def ready(self, *components):
        """Checked out and at coding-complete."""
        assert self.checkout(*components)[0] == 200
        assert self.advance("coding-complete")[0] == 200
        return self

    def release(self):
        return self.act("checkout", {"provider": SES, "sci": SCI}, "DELETE")

    def close(self, **over):
        """With the evidence that every arc and every component asks for."""
        return self.advance("closed", transition_evidence={
            "live_validation_evidence": "seen", "no_code_evidence": "written", "documentation_evidence": ["DOC-ABC123"],
        }, **over)

    def merged_main(self, number, **over):
        return self.advance("merged-main", pr_id=number, merged_at=MERGED_AT, **over)


@pytest.fixture
def world(monkeypatch):
    return lambda *args, **kwargs: World(monkeypatch, *args, **kwargs)


def envelope(answer):
    status, body = answer
    assert body.get("success") is not True, body
    return status, body["error_envelope"]["code"], body["error_envelope"]


def scope_lines(caplog):
    return [r.getMessage() for r in caplog.records if r.getMessage().startswith("[SCOPE] point=")]


# ---------------------------------------------------------------------------
# Observe changes nothing (contract section 2)
# ---------------------------------------------------------------------------

STRAY = {"files": [{"path": "a/new.py", "content": "n"}, {"path": "b/stray.py", "content": "s"}, {"path": "new.txt", "content": "u"}]}
CLEAN = {"files": [{"path": "a/new.py", "content": "n"}]}


def journey(w, files, provider=SES, sci=SCI):
    """Every place the gate sits in, in the order of a real task. Returns the answers."""
    who = {"provider": provider, "sci": sci}
    answers = [w.checkout(provider=provider, sci=sci), w.advance("coding-complete", **who)]
    made = w.desk(files["files"], **who)
    answers.append(made)
    sha = w.push({"a/more.py": "m", **({"b/more.py": "m"} if files is STRAY else {})})
    answers.append(w.committed(sha, **who))
    cci = w.task.get("commit_complete_id") or "CCI-" + "0" * 32
    answers.append(w.call("GET", f"/validate/commit-complete/{cci}", query={"repo": REPO, "head": sha, "base": "v4/main"}))
    answers.append(w.call("GET", f"/validate/commit-complete/{cci}"))
    answers.append(w.advance("pr", **who))
    w.merge(7)
    answers.append(w.merged_main(7, **who))
    answers.append(w.checkout("comp-a", "comp-b", provider=provider, sci=sci))
    w.task["status"] = "deploy-success"
    if files is STRAY:
        w.task["components"].append("comp-their-docs")
    answers.append(w.close(**who))
    return answers


@pytest.fixture
def root_logger_at_warning():
    """ENC-TSK-U27-0R. Production's function has no log level setting, so its root logger stays at WARNING. Gamma's has
    INFO in its settings, which is why missing lines do not show there."""
    root, before = logging.getLogger(), logging.getLogger().level
    root.setLevel(logging.WARNING)
    yield
    root.setLevel(before)


def test_every_point_writes_its_line_when_the_root_logger_drops_info(world, caplog, root_logger_at_warning):
    journey(world(None), CLEAN)
    points = {re.match(r"\[SCOPE\] point=(\S+) mode=observe ", line).group(1) for line in scope_lines(caplog)}
    assert points == {sg.CHECKOUT, sg.DESK_COMMIT, sg.COMMITTED, sg.PR_GATE, sg.MERGED, sg.CLOSED}


def same_world(w):
    """The task without what this stage adds to it."""
    return {k: v for k, v in w.task.items() if k not in SCOPE_FIELDS}


def without_scope(answers):
    out = []
    for status, body in json.loads(json.dumps(answers)):
        body.pop("scope", None)
        if "valid" in body:  # ENC-TSK-V51 adds two fields to the gate's answer; older gates do not read them
            body.pop("commit_sha", None), body.pop("in_head", None)
        for stamp in ("checked_out_at", "created_at"):  # the moment of the call, different in every run
            body.pop(stamp, None)
        if isinstance(body.get("task"), dict):
            body["task"] = {k: v for k, v in body["task"].items() if k not in SCOPE_FIELDS}
        out.append((status, body))
    return out


def reference(monkeypatch, files, **who):
    """The same journey with the gate taken out: what the service answered before this stage."""
    with monkeypatch.context() as m:
        w = World(m)
        m.setattr(lf, "_scope_gate", None)
        return without_scope(journey(w, files, **who)), same_world(w)


CALLERS = {"a session with its claim": {}, "a caller that is no session": {"provider": "github", "sci": None}}


@pytest.mark.parametrize("mode", [None, "observe", "off"])
@pytest.mark.parametrize("who", CALLERS)
@pytest.mark.parametrize("files", [CLEAN, STRAY], ids=["clean", "stray"])
def test_at12_every_answer_is_the_one_from_before(world, monkeypatch, files, who, mode):
    before, task_before = reference(monkeypatch, files, **CALLERS[who])
    w = world(mode)
    answers = journey(w, files, **CALLERS[who])
    assert without_scope(answers) == before
    assert same_world(w) == task_before
    assert "scope_latch" not in w.task
    if not CALLERS[who]:
        assert [status for status, _ in before] == [200] * 10  # the reference journey is a real one


FAULTY = [f.name for f in dataclasses.fields(sg.Deps)]


class Broken:
    """Stands in for a DynamoDB client: every method does the same bad thing."""

    def __init__(self, act):
        self.act = act

    def __getattr__(self, _name):
        return self.act


def break_dependency(monkeypatch, name, act):
    real = lf._scope_deps

    def deps():
        value = Broken(act) if name == "ddb" else "component-registry" if name == "components_table" else act
        return dataclasses.replace(real(), **{name: value})

    monkeypatch.setattr(lf, "_scope_deps", deps)


class Stop(BaseException):
    """Not an Exception: a plain ``except Exception`` does not catch it."""


LOCAL = ("uses_github", "time_left", "clock", "now")  # no input or output of their own: they can raise, not hang
ERRORS = [RuntimeError("secret text"), KeyError("Item"), TimeoutError(), Stop()]


@pytest.mark.parametrize(
    "name,error",
    [pytest.param(n, e, id=f"{n}-{type(e).__name__}") for n in FAULTY for e in ERRORS
     if n != "components_table" and not (n in LOCAL and isinstance(e, Stop))],
)
def test_observe_stands_when_a_dependency_raises(world, monkeypatch, caplog, name, error):
    before, task_before = reference(monkeypatch, STRAY)
    w = world()

    def act(*_args, **_kwargs):
        raise error

    break_dependency(monkeypatch, name, act)
    caplog.set_level(logging.INFO)
    answers = journey(w, STRAY)
    assert without_scope(answers) == before and same_world(w) == task_before
    assert "[SCOPE]" in caplog.text and "secret text" not in caplog.text


@pytest.mark.parametrize("name", [n for n in FAULTY if n not in ("components_table", *LOCAL)])
def test_observe_stands_and_time_is_bounded_when_a_dependency_hangs(world, monkeypatch, name):
    before, task_before = reference(monkeypatch, STRAY)
    scale = 20  # the same shares of a budget of 0.25 seconds
    for table in ("TOTAL_SECONDS", "READ_SECONDS"):
        monkeypatch.setattr(sg, table, {k: v / scale for k, v in getattr(sg, table).items()})
    monkeypatch.setattr(sg, "MODE_SECONDS", sg.MODE_SECONDS / scale)
    w = world()
    never = threading.Event()
    break_dependency(monkeypatch, name, lambda *_a, **_k: never.wait(2))  # eight times the budget
    took = []
    real = lf._scope_call

    def timed(*args, **kwargs):
        started = time.monotonic()
        try:
            return real(*args, **kwargs)
        finally:
            took.append(time.monotonic() - started)

    monkeypatch.setattr(lf, "_scope_call", timed)
    try:
        answers = journey(w, STRAY)
    finally:
        never.set()
    assert without_scope(answers) == before and same_world(w) == task_before
    assert took and max(took) < 5.0 / scale + 0.25, took


def test_the_real_budget_of_one_verdict_is_five_seconds(world, monkeypatch, caplog):
    """The numbers of the contract, with nothing scaled: GitHub never answers, then the tracker never answers."""
    assert sg.TOTAL_SECONDS["observe"] == 5.0 and sg.READ_SECONDS["observe"] < 5.0
    w = world().ready()
    never = threading.Event()
    break_dependency(monkeypatch, "github", lambda *_a: never.wait(12))
    caplog.set_level(logging.INFO)
    started = time.monotonic()
    status, body = w.committed(w.push({"a/new.py": "n"}))
    took = time.monotonic() - started
    never.set()
    assert status == 200 and body["commit_complete_id"] and took < 5.0
    assert body["scope"]["codes"] == ["SCOPE_CHANGE_SET_UNAVAILABLE"] and body["scope"]["reason"] == "budget_spent"
    assert "codes=SCOPE_CHANGE_SET_UNAVAILABLE" in scope_lines(caplog)[-1]


def test_a_slow_request_leaves_the_handler_its_time(world, monkeypatch):
    """25 of the function's 30 seconds are gone: observe skips the verdict, enforce refuses to go on without one."""
    for mode, expected in (("observe", 200), ("enforce", 503)):
        w = world(mode).ready()
        sha = w.push({"a/new.py": "n"})
        real = lf._scope_deps
        with monkeypatch.context() as m:
            m.setattr(lf, "_scope_deps", lambda: dataclasses.replace(real(), time_left=lambda: 5.0))
            calls = len(w.calls)
            assert w.committed(sha)[0] == expected
            assert not [c for c in w.calls[calls:] if "/compare/" in c["path"]]


HOOKS = ["commit_in_head", "checkout_before", "checkout_after", "latch_refusal", "judge_advance", "settle_advance", "close_refusal",
         "validate_commit_complete", "commit_refusal"]


@pytest.mark.parametrize("hook", HOOKS)
@pytest.mark.parametrize("mode", ["observe", "enforce"])
def test_a_crash_inside_any_hook_is_one_log_line(world, monkeypatch, caplog, hook, mode):
    before, task_before = reference(monkeypatch, CLEAN)
    w = world(mode)

    def crash(*_a, **_k):
        raise ZeroDivisionError("secret text")

    monkeypatch.setattr(sg, hook, crash)
    answers = journey(w, CLEAN)
    if hook == "checkout_before" and mode == "enforce":
        assert envelope(answers[2])[1] == "SCOPE_NOT_PINNED"  # nothing was pinned, and enforce says so
        return
    assert without_scope(answers) == before and same_world(w) == task_before
    if hook != "latch_refusal":
        assert f"[SCOPE] error=ZeroDivisionError at={hook}" in caplog.text
    assert "secret text" not in caplog.text


def test_every_hook_is_called_through_the_one_wrapper():
    source = open(os.path.join(HERE, "lambda_function.py")).read()
    called = re.findall(r'_scope_call\(\s*"([a-z_]+)"', source)
    assert sorted(set(called)) == sorted([*HOOKS, "train_head_refusal"])  # that one: test_desk_train_t66_v51.py, no single task's journey has it
    outside = [ln for ln in source.splitlines() if "_scope_gate." in ln]
    assert all("Deps" in ln or "ScopeUnavailable" in ln for ln in outside), outside
    for name in ("desk_commit.py", "desk_writes.py", "desk_runs.py"):
        assert "import scope_" not in open(os.path.join(HERE, name)).read()


def test_the_service_works_when_the_module_cannot_be_imported(monkeypatch):
    monkeypatch.setitem(sys.modules, "scope_gate", None)  # makes ``import scope_gate`` raise
    spec = importlib.util.spec_from_file_location("checkout_service_u27_no_gate", os.path.join(HERE, "lambda_function.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module._scope_gate is None
    assert module._scope_call("checkout_before", 1, 2, 3) is None


def test_the_client_for_scope_reads_gives_up_early(monkeypatch):
    monkeypatch.setattr(lf, "_scope_ddb", None)
    deps = lf._scope_deps()
    config = deps.ddb.meta.config
    assert (config.connect_timeout, config.read_timeout) == (1, 2)
    assert config.retries["total_max_attempts"] == 2


GAMMA, PROD = "enceladus-checkout-service-gamma", "enceladus-checkout-service"


def service_with(monkeypatch, **env):
    """The service module, loaded with exactly these settings of the ones that choose a registry table."""
    for name in ("COMPONENTS_TABLE", "SCOPE_REGISTRY_TABLE", "ENVIRONMENT_SUFFIX", "ENV_SUFFIX", "AWS_LAMBDA_FUNCTION_NAME"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    spec = importlib.util.spec_from_file_location("checkout_service_u27_tables", os.path.join(HERE, "lambda_function.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("env, scope", [
    ({"AWS_LAMBDA_FUNCTION_NAME": GAMMA, "SCOPE_REGISTRY_TABLE": "component-registry-gamma"}, "component-registry-gamma"),
    ({"AWS_LAMBDA_FUNCTION_NAME": GAMMA}, ""),  # gamma without the setting: no table, never production's
    ({"AWS_LAMBDA_FUNCTION_NAME": GAMMA, "SCOPE_REGISTRY_TABLE": " "}, ""),
    ({"AWS_LAMBDA_FUNCTION_NAME": GAMMA, "COMPONENTS_TABLE": "x"}, ""),
    ({"AWS_LAMBDA_FUNCTION_NAME": PROD, "SCOPE_REGISTRY_TABLE": "component-registry"}, "component-registry"),
    ({"AWS_LAMBDA_FUNCTION_NAME": PROD}, "component-registry"),  # production falls back to the table its gates read
])
def test_the_scope_check_reads_its_own_table_setting(monkeypatch, env, scope):
    assert service_with(monkeypatch, **env)._scope_deps().components_table == scope


def test_the_older_gates_still_ask_for_their_own_table(monkeypatch):
    """ENC-ISS-947: on gamma that table is production's, the role is denied there, and the gates pass as before."""
    module = service_with(monkeypatch, AWS_LAMBDA_FUNCTION_NAME=GAMMA, SCOPE_REGISTRY_TABLE="component-registry-gamma")
    asked = []

    class Denied:
        def get_item(self, **kw):
            asked.append(kw["TableName"])
            raise RuntimeError("AccessDeniedException")

    module._ddb = Denied()
    assert module._get_required_transition_type(["comp-a"]) is None
    assert module._get_component_required_transition_types(["comp-a"]) == set()
    module._get_components_lifecycle(["comp-a"])
    module._get_component_transition_type("comp-a")
    assert len(asked) == 4 and set(asked) == {"component-registry"}


def test_gamma_without_the_setting_logs_unreadable_and_asks_nobody(monkeypatch, caplog):
    """The real client: it refuses an empty table name before anything is sent."""
    deps = service_with(monkeypatch, AWS_LAMBDA_FUNCTION_NAME=GAMMA)._scope_deps()
    sent = []
    deps.ddb.meta.events.register("before-send.dynamodb.*", lambda **kw: sent.append(kw))
    caplog.set_level(logging.INFO)
    mode = scope_store.load_mode(deps.ddb, deps.components_table, "example-org/example-repo")
    assert (mode["mode"], mode["stage"]) == ("observe", "A")
    assert [r.getMessage() for r in caplog.records if "[SCOPE]" in r.getMessage()] == [
        "[SCOPE] error=mode_unreadable repo=example-org/example-repo type=ParamValidationError"]
    with pytest.raises(scope_store.ScopeUnavailable, match="manifest_unreadable:ParamValidationError"):
        scope_store.load_manifest(deps.ddb, deps.components_table, "example-org/example-repo")
    assert sent == []


# ---------------------------------------------------------------------------
# What the gate says, and to whom
# ---------------------------------------------------------------------------


def test_the_log_line_has_the_contract_fields_and_no_path(world, caplog):
    w = world("observe").ready()
    caplog.set_level(logging.INFO)
    status, body = w.committed(w.push({"a/new.py": "n", "b/stray.py": "s", "zzz/unowned.py": "u"}))
    assert status == 200
    line = scope_lines(caplog)[-1]
    assert line == (
        "[SCOPE] point=committed mode=observe stage=A repo=example-org/example-repo task=PRJ-TSK-1 result=fail "
        "would_refuse=true codes=SCOPE_OUTSIDE files=3 outside=1 unowned=1"
    )
    for record in caplog.records:
        text = record.getMessage()
        if "[SCOPE]" in text:
            assert "stray" not in text and "zzz" not in text and SCI not in text


def test_a_repository_name_from_a_request_cannot_forge_a_log_line(world, caplog):
    w = world("observe").ready()
    caplog.set_level(logging.INFO)
    forged = "example-repo#\n[SCOPE] point=committed mode=enforce would_refuse=false"
    w.hub.handle = lambda *_a: (200, {})  # GitHub answers 200 to a name cut off at the #
    w.committed(w.tip, evidence={"owner": "example-org", "repo": forged})
    assert scope_lines(caplog) and not any("\n" in line for line in scope_lines(caplog))


def test_the_github_token_is_for_the_one_repository_and_reads_only(world):
    w = world("observe").ready()
    start = len(w.calls)
    w.committed(w.push({"a/new.py": "n"}))
    scoped = [c for c in w.calls[start:] if c["scope"]]
    assert scoped and all(c["method"] == "GET" for c in scoped)
    assert all(c["scope"] == {"repositories": ["example-repo"], "permissions": {"contents": "read", "pull_requests": "read"}}
               and c["timeout"] <= sg.GITHUB_SECONDS for c in scoped)


@pytest.mark.parametrize("answer", ["excluded", "unregistered", "no app"])
def test_a_repository_the_server_may_not_read_is_not_judged(world, monkeypatch, answer):
    w = world("observe").ready()
    names = {"excluded": "secret", "unregistered": "unknown", "no app": "example-repo"}
    reasons = {"excluded": "repo_excluded", "unregistered": "repo_not_registered", "no app": "github_app_not_configured"}
    if answer == "no app":
        monkeypatch.setattr(lf, "GITHUB_APP_ID", "")
        monkeypatch.setattr(lf, "_validate_commit", lambda *_a: (True, ""))
    start = len(w.calls)
    status, body = w.committed(w.push({"a/new.py": "n"}), evidence={"owner": "example-org", "repo": names[answer]})
    assert status == 200 and body["scope"]["reason"] == reasons[answer]
    assert not [c for c in w.calls[start:] if c["scope"]]


def test_a_bounded_call_gives_back_the_value_and_the_error():
    assert sg._bounded(1, lambda x: x + 1, 1) == 2
    with pytest.raises(KeyError):
        sg._bounded(1, lambda: {}["x"])
    with pytest.raises(scope_store.ScopeUnavailable):
        sg._bounded(0, lambda: 1)


def test_an_answer_is_always_plain_json():
    from decimal import Decimal

    assert sg._plain({"a": Decimal("1.5"), "b": (1, 2), 3: {"c": object}})["b"] == [1, 2]


@pytest.mark.parametrize("reached", [True, False], ids=["direct invoke", "HTTP fallback"])
def test_the_tracker_can_tell_this_service_by_a_top_level_key_of_the_direct_event_only(monkeypatch, reached):
    """Contract section 7. A caller that comes over HTTP cannot set such a key, so it is never a header or a body field."""
    events, requests = [], []

    class Invoke:
        def invoke(self, **kwargs):
            if not reached:
                raise lf.ClientError({"Error": {"Code": "AccessDeniedException", "Message": "x"}}, "Invoke")
            events.append(json.loads(kwargs["Payload"]))
            return {"Payload": io.BytesIO(json.dumps({"statusCode": 200, "body": "{}"}).encode())}

    def urlopen(request, **_):
        requests.append(request)
        raise urllib.error.HTTPError(request.full_url, 400, "x", {}, io.BytesIO(b'{"error": "RESERVED_FIELD"}'))

    monkeypatch.setenv("CHECKOUT_TRACKER_INVOKE_MODE", "direct")
    monkeypatch.setattr(lf, "_get_lambda_client", Invoke)
    monkeypatch.setattr(lf.urllib.request, "urlopen", urlopen)
    answer = lf._set_task_field(PROJECT, TASK, "checkout_components", ["comp-a"], provider=SES)
    if reached:
        event, = events
        assert event.pop("enceladus_internal_caller") == "checkout_service" and not requests
        assert "internal_caller" not in json.dumps(event).lower().replace("-", "_") and answer[0] == 200
    else:
        request, = requests
        sent = f"{request.full_url} {request.header_items()} {request.data}".lower().replace("-", "_")
        assert "checkout_components" in sent and "internal_caller" not in sent and answer[0] == 400


def test_module_constants_agree_with_their_sources():
    import desk_commit

    assert sg.KEEP_SECONDS_DESK_COMMIT > desk_commit.DEADLINE_SECONDS
    template = open(os.path.join(HERE, "..", "..", "..", "infrastructure", "cloudformation", "02-compute.yaml")).read()
    function = template.split('FunctionName: !Sub "enceladus-checkout-service${EnvironmentSuffix}"', 1)[1].split("AWS::Lambda::Function", 1)[0]
    assert float(re.search(r"^      Timeout: (\d+)$", function, re.M).group(1)) == lf._FUNCTION_SECONDS
    assert sv.EVIDENCE_POINTS == (sg.COMMITTED, sg.MERGED)
