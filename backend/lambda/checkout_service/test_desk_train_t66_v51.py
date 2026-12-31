"""ENC-TSK-V51 (BRD DOC-90586B972525 3.5.2, 3.5.3): what the commit gate and the scope check say about a train. The world is
the one of test_scope_gate_u27.py: the real lambda_handler over a tracker, the tables and a git repository."""
import copy
import json

import pytest

import desk_train as dt
from test_scope_gate_u27 import MERGED_AT, OTHER, PROJECT, REPO, SCI, SES, TASK, World, lf

SECOND, THIRD = "PRJ-TSK-002", "PRJ-TSK-003"
TRAIN = "TRN-example-repo-v4/main-1"
TOKENS = "enceladus-checkout-tokens"


class Three(World):
    """TASK committed with a CCI through the service, two more tasks as the tracker has them, and a train of the three."""

    def __init__(self, monkeypatch, stray=False, mode="enforce", **more):
        super().__init__(monkeypatch, mode=mode, components=("comp-a",))
        self.others = {}
        self.moved = []
        self.ready()
        self.commits = {TASK: self.hub.change(self.start, {"a/one.py": "a2", **({"strict/x.py": "x"} if stray else {})}, "lane1")}
        if stray:
            self.mode("off")
        status, out = self.committed(self.commits[TASK])
        assert status == 200, out
        self.mode(mode, **more)
        self.cci = out["commit_complete_id"]
        self.other(SECOND, "comp-b", {"b/new.py": "n"})
        self.other(THIRD, "comp-docs", {"docs/n.md": "n"})
        head = self.tip
        for n, sha in enumerate(self.commits.values()):
            files = {**self.hub.files_of(head), **{p: c for p, c in self.hub.files_of(sha).items() if self.hub.files_of(self.start).get(p) != c}}
            head = self.hub.commit(files, (head, sha), message=str(n), branch="train/v4/main-1")
        self.head = head
        self.train()

    def other(self, task_id, component, changes):
        self.commits[task_id] = self.hub.change(self.start, changes)
        self.others[task_id] = {"item_id": task_id, "project_id": PROJECT, "status": "pr", "transition_type": "github_pr_deploy", "commit_sha": self.commits[task_id], "checkout_components": [component], "components": [component], "history": []}

    def train(self, **over):
        doc = {"train_id": TRAIN, "repo": REPO, "base": "v4/main", "base_sha": self.tip, "head_sha": self.head, "pr_number": 9, "state": "open",
               "conductor_session": "ENC-SES-LEAD", "lanes": [{"task_id": t, "project_id": PROJECT, "commit_sha": c, "result": "merged"} for t, c in self.commits.items()], **over}
        for key, value in {dt.train_key(TRAIN): doc, **{dt.task_key(t): {"state": "riding", "train_id": TRAIN} for t in self.commits}}.items():
            self.tables.put(TOKENS, key, {"pk": key, "rev": 1, "doc": json.dumps(value)})
        self.doc = doc

    def tracker(self, method, path, payload=None):
        for task_id, task in self.others.items():
            if f"/{task_id}" in path:
                if method == "PATCH":
                    self.moved.append((task_id, payload))
                    task["status"] = payload["value"]
                return 200, {"success": True, "record": copy.deepcopy(task)}
        if method == "PATCH" and (payload or {}).get("provider") == dt.ACTOR:
            self.moved.append((TASK, payload))
        return super().tracker(method, path, payload)

    def gate(self, head=None, **query):
        status, out = self.call("GET", f"/validate/commit-complete/{self.cci}", query={"repo": REPO, "head": head or self.head, "base": "v4/main", **query})
        assert status == 200
        return out

    def merged(self):
        self.merge(9, head=self.head)
        self.task["status"] = "pr"
        return self.hub.pulls[9]["merge_commit_sha"]

    def move(self, task_id):
        lane = next(x for x in self.doc["lanes"] if x["task_id"] == task_id)
        return lf._train_move(self.doc, lane, "merged-main", {"pr_id": 9, "merged_at": MERGED_AT, "merge_sha": self.hub.pulls[9]["merge_commit_sha"]})


@pytest.fixture
def three(monkeypatch):
    return lambda **kw: Three(monkeypatch, **kw)


def test_three_tasks_with_three_components_pass_the_gate_and_the_merge(three):  # AC-20
    w = three()
    scope = w.gate()["scope"]
    assert scope["mode"] == "enforce" and scope["result"] == "pass" and not scope["would_refuse"] and scope["train_id"] == TRAIN
    assert set(scope["owners"]) == {"comp-a", "comp-b", "comp-docs"}  # the head was judged, not the lane alone
    assert lf._scope_call("train_head_refusal", dt.scope_view(w.doc)) is None
    w.merged()
    for task_id in w.commits:
        status, out = w.move(task_id)
        assert status == 200, out
        assert "result=pass" in out["checked"]
    assert [(t, p["value"], p["provider"], p["train_id"]) for t, p in w.moved] == [(t, "merged-main", dt.ACTOR, TRAIN) for t in w.commits]
    assert all(set(p["transition_evidence"]) == {"pr_id", "merged_at", "merge_sha"} for _, p in w.moved)


def test_without_the_train_the_same_head_is_refused(three):
    w = three()
    w.train(head_sha="f" * 40)
    assert w.gate()["scope"]["codes"] == ["SCOPE_VIOLATION"] or w.gate()["scope"]["would_refuse"]


def test_a_lane_with_one_path_outside_its_own_components_is_refused(three):  # AC-20
    w = three(stray=True)
    w.others[SECOND]["checkout_components"] = ["comp-b", "comp-strict"]  # another lane may touch it; this one still may not
    scope = w.gate()["scope"]
    assert scope["would_refuse"] and scope["detail"]["outside_paths"][0]["path"] == "strict/x.py" and scope["train_id"] == TRAIN
    w.merged()
    status, out = w.move(TASK)
    assert status == 409 and "strict/x.py" in json.dumps(out) and not w.moved and not w.task.get("scope_latch")


def test_a_head_that_holds_more_than_its_lanes_is_refused_before_the_merge(three):
    w = three()
    w.head = w.hub.change(w.head, {"strict/x.py": "x"})
    w.train()
    assert w.gate()["scope"]["would_refuse"]
    refusal = lf._scope_call("train_head_refusal", dt.scope_view(w.doc))
    assert refusal["status"] == 409 and "strict/x.py" in json.dumps(refusal)


def test_what_cannot_be_judged_is_not_a_pass(three):
    w = three()
    del w.others[THIRD]["checkout_components"]
    assert w.gate()["scope"]["would_refuse"] and lf._scope_call("train_head_refusal", dt.scope_view(w.doc))
    w.others.pop(THIRD)
    assert w.gate()["scope"]["would_refuse"] and lf._scope_call("train_head_refusal", dt.scope_view(w.doc))


@pytest.mark.parametrize("mode", ["observe", "off"])
def test_only_enforce_refuses(three, mode):
    w = three(stray=True, mode=mode)
    assert lf._scope_call("train_head_refusal", dt.scope_view(w.doc)) is None
    w.merged()
    assert w.move(TASK)[0] == 200


def test_the_builder_of_a_refused_task_finishes_it_by_hand(three):  # BRD 3.3.3
    w = three()
    w.train(state="merged", merge={"merge_sha": w.merged(), "merged_at": MERGED_AT, "head_sha": w.head})
    status, out = w.merged_main(9)
    assert status == 200 and out["scope"]["result"] == "pass" and list(out["scope"]["owners"]) == ["comp-a"]


@pytest.mark.parametrize("mode", ["enforce", "warn"])
def test_what_was_pushed_on_top_and_merged_in_the_browser_is_judged_for_the_builder_too(three, mode):
    """The desk records no merge for a head it did not build, so the builder answers for the whole pull request, as before trains."""
    w = three(mode=mode)
    w.head = w.hub.change(w.head, {"strict/evil.py": "x"})
    w.merged()
    status, out = w.merged_main(9)
    if mode == "enforce":
        assert status >= 400 and "strict/evil.py" in json.dumps(out) and w.task["status"] == "pr"
    else:
        assert status == 200 and out["scope"]["result"] == "fail"


def test_the_commit_rule_and_the_required_checks_run_for_each_task(three, monkeypatch):  # V49 AC-3
    w = three()
    w.merged()
    seen = []
    monkeypatch.setattr(lf, "_required_checks_call", lambda task, scope, repo, pr: seen.append((task["item_id"], sorted(scope.result["owners"]), repo, pr)) or (
        ({"status": 409, "code": "REQUIRED_CHECK_FAILED", "message": "no", "details": {}}, None) if task["item_id"] == SECOND else (None, None)))
    assert [w.move(t)[0] for t in w.commits] == [200, 409, 200]
    assert seen == [(TASK, ["comp-a"], REPO, 9), (SECOND, ["comp-b"], REPO, 9), (THIRD, ["comp-docs"], REPO, 9)]
    w.others[THIRD].update(status="pr", commit_sha=w.hub.change(w.start, {"docs/z.md": "z"}))
    status, out = w.move(THIRD)
    assert status == 409 and out["error_envelope"]["code"] == "MERGE_NOT_THIS_TASKS"
    assert lf._train_move(w.doc, w.doc["lanes"][0], "deploy-success", {})[0] == 400


def test_the_answer_names_the_commit_and_whether_the_head_has_it(three):
    w = three()
    out = w.gate()
    assert out["commit_sha"] == w.commits[TASK] and out["in_head"] is True
    assert w.gate(head=w.commits[TASK])["in_head"] is True
    assert w.gate(head=w.commits[SECOND])["in_head"] is False
    assert w.gate(repo=OTHER)["in_head"] in (True, None) and w.gate(repo="example-org/secret")["in_head"] is None
    assert w.gate(repo="example-org/unknown")["in_head"] is None and w.gate(head="v4/main")["in_head"] is None
    plain = w.call("GET", f"/validate/commit-complete/{w.cci}")[1]
    assert set(plain) == {"valid", "token_id", "token_type", "task_id", "project_id", "created_at"}


def test_an_id_from_before_this_field_uses_the_commit_of_its_task(three):
    w = three()
    del w.tables.rows[(TOKENS, w.cci)]["commit_sha"]
    assert w.gate()["commit_sha"] == w.commits[TASK]
    w.task["commit_complete_id"] = "CCI-" + "9" * 32
    assert w.gate()["commit_sha"] is None and w.gate()["in_head"] is None


def test_nobody_may_call_with_the_servers_own_name(three):
    w = three()
    for body in ({"provider": "system:train"}, {"provider": SES, "active_agent_session_id": " System:Train "}):
        for action in ("advance", "log", "checkout", "train_board"):
            status, out = w.act(action, {"sci": SCI, "target_status": "pr", "description": "x", **body})
            assert status == 403 and out["error_envelope"]["code"] == "SYSTEM_ACTOR_RESERVED"
