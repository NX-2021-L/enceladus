"""The fake world of the train tests: a tracker, the token table and a small GitHub that really merges.

Every id is synthetic and nothing here touches the network or AWS. The repository is a dictionary of commits (parents and
files), so ancestry, conflicts and merge commits are computed, not scripted.
"""
import copy
import os
import re
import sys
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "shared_layer", "python"))

import desk_train as dt  # noqa: E402
import desk_writes as dw  # noqa: E402
from enceladus_shared import code_repos  # noqa: E402

REPO = "NX-2021-L/trainyard"
PROJECT, PLAN = "yardproject", "YRD-PLN-001"
LEAD, CLERK, OTHER = "ENC-SES-LEAD", "ENC-SES-CLERK", "ENC-SES-OTHER"
SCI = "SCI-" + "a" * 32
T0 = 1798704000.0  # 2026-12-31T08:00:00Z


class FakeStore:
    """DynamoStore's two methods. ``race`` runs once before the next put, as another caller would."""

    def __init__(self):
        self.items, self.expiring, self.race, self.fail, self.puts = {}, set(), None, None, []

    def get(self, pk):
        if self.fail == "get":
            raise TimeoutError("table")
        rev, doc = self.items.get(pk, (0, None))
        return rev, copy.deepcopy(doc)

    def put(self, pk, doc, expected, *, expires=False):
        if self.fail == "put":
            raise TimeoutError("table")
        if self.race:
            race, self.race = self.race, None
            race()
        if self.items.get(pk, (0, None))[0] != expected:
            raise dt.RevisionConflict(pk)
        self.items[pk] = (expected + 1, copy.deepcopy(doc))
        self.puts.append(pk)
        (self.expiring.add if expires else self.expiring.discard)(pk)
        return expected + 1

    def doc(self, pk):
        return self.items.get(pk, (0, None))[1]


class GitHub:
    """One repository. ``perms`` of every call are recorded, so a test can say what a token was allowed to do."""

    def __init__(self, repo=REPO, default="main"):
        self.repo, self.default = repo, default
        self.commits, self.refs, self.pulls, self.runs, self.calls = {}, {}, {}, {}, []
        self.fail = {}  # (method, regex) -> (status, body), answered instead of doing it
        self.n = 0
        self.refs[default] = self.commit({"README.md": "1"})

    def commit(self, files, *parents):
        self.n += 1
        sha = f"{self.n:040x}"
        self.commits[sha] = {"parents": list(parents), "files": dict(files)}
        return sha

    def push(self, branch, changes, parent=None):
        """One commit with ``changes`` (path -> content, None deletes) on the branch, or on ``parent`` / the default branch."""
        start = parent or self.refs.get(branch) or self.refs[self.default]
        files = {**self.commits[start]["files"], **changes}
        self.refs[branch] = self.commit({k: v for k, v in files.items() if v is not None}, start)
        return self.refs[branch]

    def ancestors(self, sha):
        seen, todo = [], [sha]
        while todo:
            c = todo.pop(0)
            if c not in seen:
                seen.append(c)
                todo.extend(self.commits[c]["parents"])
        return seen

    def merge_base(self, a, b):
        theirs = set(self.ancestors(b))
        return next(c for c in self.ancestors(a) if c in theirs)

    def resolve(self, ref):
        return ref if ref in self.commits else self.refs.get(ref)

    def merge(self, base, head):
        """(status, sha): 204 when contained, 409 on a conflict, else a merge commit on the base branch."""
        ours, theirs = self.refs[base], self.resolve(head)
        if theirs in self.ancestors(ours):
            return 204, None
        root = self.commits[self.merge_base(ours, theirs)]["files"]
        a, b = self.commits[ours]["files"], self.commits[theirs]["files"]
        out = {}
        for path in set(a) | set(b) | set(root):
            x, y, r = a.get(path), b.get(path), root.get(path)
            if x != r and y != r and x != y:
                return 409, None
            keep = y if x == r else x
            if keep is not None:
                out[path] = keep
        self.refs[base] = self.commit(out, ours, theirs)
        return 201, self.refs[base]

    def pull_view(self, p):
        view = {k: v for k, v in p.items() if k not in ("head_ref", "base_ref")}
        head = p["merged_head"] if p["merged"] else self.refs.get(p["head_ref"])
        view.update(html_url=f"https://github.example/pr/{p['number']}", head={"ref": p["head_ref"], "sha": head, "repo": {"full_name": self.repo}},
                    base={"ref": p["base_ref"], "sha": self.refs[p["base_ref"]], "repo": {"full_name": self.repo, "default_branch": self.default}})
        return view

    def open_pull(self, head, base, title="t", body="b"):
        number = 100 + len(self.pulls)
        self.pulls[number] = {"number": number, "head_ref": head, "base_ref": base, "title": title, "body": body, "state": "open", "draft": False,
                              "merged": False, "merged_at": None, "merge_commit_sha": None, "mergeable_state": "clean", "updated_at": "2026-12-31T07:00:00Z"}
        return self.pulls[number]

    def set_runs(self, sha, conclusion="success", status="completed", run_id=None, name="CI"):
        run_id = run_id or 5000 + sum(len(v) for v in self.runs.values())
        self.runs.setdefault(sha, []).append({
            "id": run_id, "name": name, "workflow_id": 1, "event": "pull_request", "status": status, "conclusion": conclusion, "head_sha": sha,
            "html_url": f"https://github.example/run/{run_id}", "created_at": "2026-12-31T08:00:00Z", "run_number": run_id, "run_attempt": 1})
        return run_id

    def call(self, method, path, perms, body):
        self.calls.append((method, path, dict(perms), body))
        for (m, rx), answer in self.fail.items():
            if m == method and re.search(rx, path):
                return answer(body) if callable(answer) else answer
        url, _, qs = path.partition("?")
        q = dict(urllib.parse.parse_qsl(qs))
        root = f"/repos/{self.repo}"
        assert url.startswith(root), path
        rest = urllib.parse.unquote(url[len(root):])
        if method == "GET" and rest == "":
            return 200, {"default_branch": self.default}
        m = re.fullmatch(r"/compare/(.+)\.\.\.(.+)", rest)
        if m:
            base, head = self.resolve(m[1]), self.resolve(m[2])
            if not base or not head:
                return 404, {"message": "Not Found"}
            mb = self.merge_base(head, base)
            new = [c for c in self.ancestors(head) if c not in set(self.ancestors(base))]
            behind = [c for c in self.ancestors(base) if c not in set(self.ancestors(head))]
            a, b = self.commits[mb]["files"], self.commits[head]["files"]
            files = [{"filename": p, "status": "modified"} for p in sorted(set(a) | set(b)) if a.get(p) != b.get(p)]
            size, page = int(q.get("per_page", 250)), int(q.get("page", 1))
            listed = [{"sha": c, "parents": [{"sha": x} for x in self.commits[c]["parents"]]} for c in reversed(new)]
            return 200, {"ahead_by": len(new), "behind_by": len(behind), "status": "ahead" if new and not behind else "diverged" if new else "behind" if behind else "identical",
                         "merge_base_commit": {"sha": mb}, "commits": listed[(page - 1) * size:page * size], "files": files}
        m = re.fullmatch(r"/commits/([0-9a-f]{40})/branches-where-head", rest)
        if m:
            return 200, [{"name": n} for n, s in self.refs.items() if s == m[1]]
        m = re.fullmatch(r"/commits/([0-9a-f]{40})/pulls", rest)
        if m:
            return 200, [self.pull_view(p) for p in self.pulls.values() if p["merge_commit_sha"] == m[1] or (p["merged"] and m[1] in self.ancestors(p["merged_head"]))]
        m = re.fullmatch(r"/git/commits/([0-9a-f]{40})", rest)
        if m:
            c = self.commits.get(m[1])
            return (200, {"sha": m[1], "parents": [{"sha": p} for p in c["parents"]], "tree": {"sha": "f" * 40}}) if c else (404, {})
        m = re.fullmatch(r"/git/ref/heads/(.+)", rest)
        if m and method == "GET":
            return (200, {"ref": f"refs/heads/{m[1]}", "object": {"sha": self.refs[m[1]]}}) if m[1] in self.refs else (404, {"message": "Not Found"})
        if method == "POST" and rest == "/git/refs":
            name = body["ref"][len("refs/heads/"):]
            if name in self.refs:
                return 422, {"message": "Reference already exists"}
            self.refs[name] = body["sha"]
            return 201, {"ref": body["ref"], "object": {"sha": body["sha"]}}
        if method == "POST" and rest == "/merges":
            status, sha = self.merge(body["base"], body["head"])
            return status, ({"sha": sha} if sha else {"message": "Merge conflict"} if status == 409 else None)
        if rest == "/pulls" and method == "GET":
            head = q.get("head", "").split(":", 1)[-1]
            return 200, [self.pull_view(p) for p in self.pulls.values() if p["head_ref"] == head and (q.get("state") == "all" or p["state"] == "open")]
        if rest == "/pulls" and method == "POST":
            return 201, self.pull_view(self.open_pull(body["head"], body["base"], body["title"], body["body"]))
        m = re.fullmatch(r"/pulls/(\d+)/files", rest)
        if m:
            p = self.pulls[int(m[1])]
            a, b = (self.commits[c]["files"] for c in (self.merge_base(self.refs[p["head_ref"]], self.refs[p["base_ref"]]), self.refs[p["head_ref"]]))
            return 200, [{"filename": f} for f in sorted(set(a) | set(b)) if a.get(f) != b.get(f)]
        m = re.fullmatch(r"/pulls/(\d+)(/merge)?", rest)
        if m:
            p = self.pulls.get(int(m[1]))
            if not p:
                return 404, {"message": "Not Found"}
            if method == "GET":
                return 200, self.pull_view(p)
            if method == "PATCH":
                p.update(body)
                return 200, self.pull_view(p)
            head = self.refs[p["head_ref"]]
            if body["sha"] != head:
                return 409, {"message": "Head branch was modified"}
            status, sha = self.merge(p["base_ref"], head)
            assert status == 201, status
            p.update(state="closed", merged=True, merged_at="2026-12-31T09:00:00Z", merge_commit_sha=sha, merged_head=head)
            return 200, {"sha": sha, "merged": True}
        if rest == "/actions/runs":
            runs = self.runs.get(q["head_sha"], [])
            return 200, {"total_count": len(runs), "workflow_runs": runs if q.get("page", "1") == "1" else []}
        if method == "POST" and re.fullmatch(r"/issues/\d+/labels", rest):
            return 200, []
        return 500, {"message": f"unexpected {method} {path}"}


class World:
    """Tasks, plans, sessions and the desk around them."""

    def __init__(self, trains=True, repo=REPO, default_ref=None, lease_repos=frozenset({"nx-2021-l/enceladus"})):
        self.repo = repo
        self.entry = {"repo": repo, "read_class": "readable", "write": True, "merge_mark": "io_word"}
        if default_ref:
            self.entry["default_ref"] = default_ref
        if trains is not None:
            self.entry["trains"] = trains
        self.github, self.store = GitHub(repo), FakeStore()
        self.tasks, self.ccis, self.logs, self.plan_logs, self.advances = {}, {}, [], [], []
        self.plans = {(PROJECT, PLAN): {"active_agent_session": True, "active_agent_session_id": LEAD, "status": "started"}}
        self.moves, self.refuse_moves = [], set()
        self.ended = {}  # session -> why
        self.log_status, self.plan_log_status = 201, 201
        self.lease_repos, self.lease_body = lease_repos, {"allowed": True}
        self.time = T0
        self.deps = dt.Deps(
            desk=dw.Deps(
                get_task=self.get_task, strict_claim=self.claim, load_registry=lambda: code_repos.build_registry([{"project_id": PROJECT, "code_repos": [self.entry]}]),
                lease=lambda repo, ses: self.lease_body, gh=self.github.call, advance=self.advance, lease_repos=self.lease_repos,
                lease_api_base="https://coord.test", log=self.log, lookup_cci=self.ccis.get,
            ),
            store=self.store, get_plan=lambda p, i: (200, self.plans[(p, i)]) if (p, i) in self.plans else (404, {}),
            log_plan=self.log_plan, move=self.move, note=self.note, session_ended=lambda s: self.ended.get(s, ""), now=lambda: self.time, clock=lambda: self.time,
        )

    def get_task(self, project, task_id):
        return (200, copy.deepcopy(self.tasks[task_id])) if task_id in self.tasks else (404, {})

    def claim(self, session, sci):
        if sci != SCI:
            raise dw.DeskWriteError(403, "SCI_REQUIRED", "no")

    def advance(self, project, task_id, body):
        self.advances.append((task_id, body))
        self.tasks[task_id]["status"] = body["target_status"]
        return 200, {}

    def log(self, project, task_id, text, provider, governance_hash):
        status = self.log_status.get(task_id, 201) if isinstance(self.log_status, dict) else self.log_status
        if status == 201:
            self.logs.append((task_id, text))
        return status, {}

    def move(self, train, lane, target, evidence):
        """The tracker's rule for the server's own actor, as ENC-TSK-V49 states it."""
        task_id = lane["task_id"]
        if task_id in self.refuse_moves:
            return 409, {"code": "NOPE", "error": "refused"}
        stored = self.store.doc(dt.train_key(train["train_id"]))
        entry = next(x for x in stored["lanes"] if x["task_id"] == task_id)
        now = self.tasks[task_id]["status"]
        merge_sha = (stored.get("merge") or {}).get("merge_sha")
        ours = entry["result"] == "merged" and entry["commit_sha"] == self.tasks[task_id]["commit_sha"] and evidence.get("pr_id") == stored["pr_number"]
        ok = train["conductor_session"] == stored["conductor_session"] and {
            ("committed", "pr"): ours and stored["state"] == "open",
            ("pr", "committed"): not merge_sha and (entry["result"] != "merged" or stored["state"] == "abandoned") and bool(evidence.get("revert_reason")),
            ("pr", "merged-main"): ours and bool(merge_sha) and evidence.get("merge_sha") == merge_sha and bool(evidence.get("merged_at"))}.get((now, target))
        if target != "merged-main":  # the task's own item must name this very train
            item = self.store.doc(dt.task_key(task_id)) or {}
            if item.get("state") != "riding" or item.get("train_id") != train["train_id"]:
                return 403, {"code": "TRAIN_ACTOR_REFUSED", "error": f"{task_id} does not ride train {train['train_id']} now"}
        assert ok, (task_id, now, target, stored["state"], entry)
        self.moves.append((task_id, target))
        self.tasks[task_id]["status"] = target
        return 200, {}

    def note(self, train, lane, text):
        return self.log(lane["project_id"], lane["task_id"], text, dt.ACTOR, None)

    def log_plan(self, project, plan_id, text, provider, governance_hash):
        if self.plan_log_status == 201:
            self.plan_logs.append((plan_id, text))
        return self.plan_log_status, {}

    def finish(self, n, changes, *, parent=None, **over):
        """A committed task with one pushed branch: what a builder has when it boards."""
        task_id = f"YRD-TSK-{n:03d}"
        branch = f"agent/yrd-tsk-{n:03d}-x"
        sha = self.github.push(branch, changes, parent)
        cci = f"CCI-{self.github.n:032x}"
        self.ccis[cci] = {"token_type": "CCI", "task_id": task_id, "project_id": PROJECT, "status": "active"}
        self.tasks[task_id] = {
            "task_id": task_id, "title": f"Change number {n}", "status": "committed", "deploy_target": "gamma", "commit_sha": sha, "commit_complete_id": cci,
            "active_agent_session": True, "active_agent_session_id": f"ENC-SES-B{n}", "checkout_components": [f"comp-{n}"], "priority": "P2",
            "transition_type": "github_pr_deploy", **over}
        return task_id

    def statement(self, task_id, **over):
        return {"command": "pytest -q", "exit_code": 0, "ran_at": "2026-12-31T07:50:00Z", "commit_sha": self.tasks[task_id]["commit_sha"], **over}

    def by_builder(self, verb, task_id, **over):
        body = {"provider": self.tasks[task_id]["active_agent_session_id"], "sci": SCI}
        if verb == "train_board":
            body["test_statement"] = self.statement(task_id)
        return dt.run(verb, self.deps, PROJECT, task_id, {**body, **over})

    def board(self, n, changes, **over):
        """A finished task, boarded. Extra keys go to the call."""
        parent = over.pop("parent", None)
        task_id = self.finish(n, changes, parent=parent)
        status, out = self.by_builder("train_board", task_id, **over)
        assert status == 200, out
        return task_id

    def by(self, session, verb, plan=PLAN, **over):
        return dt.run(verb, self.deps, PROJECT, plan, {"provider": session, "sci": SCI, "repo": self.repo, **over})

    def status(self, **query):
        status, out = dt.run_status(self.deps, {"repo": self.repo, **query})
        assert status == 200, out
        return out

    def lines(self, task_id, tag=""):
        return [t for i, t in self.logs if i == task_id and tag in t]
