"""ENC-TSK-U27-0D and 0G on the desk: github.commit.create judged before it writes (AT-6), and the pull request verbs of a
latched task. The world of fakes is in test_scope_gate_u27.py: the real ``lambda_handler`` over a git repository in memory.

Run: python3 -m pytest test_scope_desk_u27.py -q
"""

from __future__ import annotations

import base64
import logging
import subprocess

import pytest

import desk_commit
import desk_writes
from test_scope_gate_u27 import BRANCH, REPO, SCI, SES, envelope, scope_lines, world  # noqa: F401  (world is a fixture)

WRITE = [{"path": "b/new.py", "content": "x"}]


def refused(w, answer):
    """A refusal that wrote nothing at all to GitHub."""
    status, code, env = envelope(answer)
    assert w.github_writes() == [] and w.hub.writes == [] and BRANCH not in w.hub.refs
    return status, code, env


@pytest.mark.parametrize("files", [
    WRITE,
    [{"path": "a/fine.py", "content": "x"}, *WRITE],
    [{"path": "b/two.py", "delete": True}],
    [{"path": "b/two.py", "content": "b1"}],  # an older state of the file, not the one at the merge base
    [{"path": "b/logo.png", "content_base64": base64.b64encode(b"\x89PNG").decode()}],
    [{"path": "b/empty.py", "content": ""}],
], ids=["new file", "one of two", "delete", "older content", "binary", "empty"])
def test_at6_a_desk_commit_outside_scope_creates_nothing_on_github(world, files):
    w = world("enforce").ready()
    status, code, env = refused(w, w.desk(files))
    assert (status, code) == (409, "SCOPE_OUTSIDE")
    assert [o["owner"] for o in env["details"]["outside_paths"]] == ["comp-b"] and env["details"]["ways_to_clear"]
    assert "scope_latch" not in w.task  # nothing was made, so there is nothing to hold the task for


def test_at12_the_same_commit_is_made_in_observe_and_logged(world, caplog):
    caplog.set_level(logging.INFO)
    w = world("observe").ready()
    status, body = w.desk(WRITE)
    assert status == 200 and w.hub.refs[BRANCH] == body["commit_sha"] and "scope" not in body
    line = scope_lines(caplog)[-1]
    assert "point=github.commit.create mode=observe" in line and "would_refuse=true codes=SCOPE_OUTSIDE" in line
    assert "b/new.py" not in line


def test_a_commit_inside_scope_and_companions_is_made_in_enforce(world):
    w = world("enforce", "B").ready()
    status, body = w.desk([{"path": "a/new.py", "content": "x"}, {"path": "shared/dictionary.json", "content": "{}"}])
    assert status == 200 and w.hub.refs[BRANCH] == body["commit_sha"]
    assert w.committed(body["commit_sha"])[0] == 200


def test_an_unowned_file_is_refused_in_stage_b_only(world):
    w = world("enforce", "B").ready()
    assert refused(w, w.desk([{"path": "nowhere/x.py", "content": "x"}]))[1] == "SCOPE_UNOWNED"
    w.mode("enforce", "A")
    assert w.desk([{"path": "nowhere/x.py", "content": "x"}])[0] == 200


def test_a_task_that_was_never_pinned_is_refused(world):
    w = world("enforce").ready()
    del w.task["checkout_components"]
    assert refused(w, w.desk([{"path": "a/new.py", "content": "x"}]))[:2] == (409, "SCOPE_NOT_PINNED")


def test_a_manifest_that_cannot_be_read_refuses(world):
    w = world("enforce").ready()
    real = w.tables.get_item

    def get_item(**kwargs):
        if kwargs["Key"].get("component_id", {}).get("S", "").startswith("ownership-manifest#"):
            raise RuntimeError("down")
        return real(**kwargs)

    w.tables.get_item = get_item
    assert refused(w, w.desk([{"path": "a/new.py", "content": "x"}]))[:2] == (503, "SCOPE_CHANGE_SET_UNAVAILABLE")


# ---------------------------------------------------------------------------
# The way out for a session without git
# ---------------------------------------------------------------------------


def stray_branch(world):
    """A branch that changed, added and deleted files of another component, with the task latched for it."""
    w = world("enforce").ready()
    w.tip = w.hub.change(w.tip, {"b/gone.py": "g"}, "v4/main")
    head = w.push({"a/one.py": "a2", "b/two.py": "stray", "b/added.py": "stray", "b/gone.py": None})
    assert envelope(w.committed(head))[1] == "SCOPE_OUTSIDE" and w.task["scope_latch"]
    return w


def test_at7_a_desk_commit_that_puts_the_files_back_is_allowed_while_latched_and_clears_the_way(world):
    w = stray_branch(world)
    status, body = w.desk([{"path": "b/two.py", "content": "b2"}, {"path": "b/added.py", "delete": True}, {"path": "b/gone.py", "content": "g"}])
    assert status == 200, body
    status, body = w.committed(body["commit_sha"])
    assert status == 200 and body["scope"]["files"] == 1 and w.task["scope_latch"] is None


@pytest.mark.parametrize("files", [
    [{"path": "b/two.py", "content": "not what it was"}],
    [{"path": "b/two.py", "content": "b2"}, {"path": "b/other.py", "content": "x"}],
    [{"path": "b/two.py", "delete": True}],
], ids=["other content", "one more file", "deleting a file that was there"])
def test_putting_something_else_there_is_not_a_repair(world, files):
    w = stray_branch(world)
    assert envelope(w.desk(files))[1] == "SCOPE_OUTSIDE" and w.github_writes() == []


def test_a_revert_of_the_stray_commit_is_allowed_and_a_revert_of_other_work_is_not(world):
    w = world("enforce").ready()
    first = w.push({"a/one.py": "a2"})
    stray = w.push({"b/two.py": "stray"})
    status, body = w.desk(revert_of=stray)
    assert status == 200 and w.hub.files_of(body["commit_sha"])["b/two.py"][1] == b"b2"
    assert first in w.hub.ancestors(body["commit_sha"])
    w = world("enforce").ready()
    status, code, env = refused(w, w.desk(revert_of=w.tip))  # another task's commit on the working branch
    assert code == "SCOPE_OUTSIDE" and env["details"]["outside_paths"] == [{"path": "b/two.py", "owner": "comp-b"}]


def test_on_a_new_branch_a_file_equal_to_its_base_is_no_change_of_scope(world):
    """base_sha is the working branch's tip: the merge base is that commit itself, not its parent."""
    w = world("enforce").ready()
    assert w.desk([{"path": "a/new.py", "content": "x"}, {"path": "b/two.py", "content": "b2"}])[0] == 200


def test_the_blob_id_of_the_scope_check_is_gits_own(tmp_path):
    for op in (desk_commit.FileOp(path="x", mode=None, text="héllo\n", size=7), desk_commit.FileOp(path="x", mode=None, raw=b"\x00\xff", size=2),
               desk_commit.FileOp(path="x", mode=None, text="", size=0)):
        data = op.raw if op.raw is not None else op.text.encode()
        out = subprocess.run(["git", "hash-object", "--stdin"], input=data, capture_output=True, check=True, cwd=tmp_path)
        assert desk_commit._state_after(op) == (None, out.stdout.decode().strip())


# ---------------------------------------------------------------------------
# Pull request verbs of a latched task (0G)
# ---------------------------------------------------------------------------

LATCH = {"repo": REPO, "head": "d" * 40, "point": "committed", "codes": ["SCOPE_OUTSIDE"], "manifest_hash": "0" * 16, "set_at": "2026-12-24T00:00:00Z"}
PR_VERBS = sorted(set(desk_writes.VERBS) - {"commit_create"})


def verb(w, action, io_word=False):
    word = {"io_word": True, "head_sha": w.tip} if io_word else {}
    return w.act(action, {"provider": SES, "sci": SCI, "pr_number": 7, "head": BRANCH, "base": "v4/main", "title": "t",
                          "body": "b", "label": "cost-approved", **word})


def test_the_list_of_pull_request_verbs_is_complete():
    # Production (ENC-TSK-U27-0Q) has six: github.pr.ready and github.pr.label (ENC-TSK-U07) are not on main.
    assert len(PR_VERBS) == 6 and all(v.startswith("pr_") for v in PR_VERBS)


@pytest.mark.parametrize("io_word", [False, True])
@pytest.mark.parametrize("action", PR_VERBS)
def test_a_latched_task_does_nothing_to_a_pull_request(world, action, io_word):
    w = world("enforce").ready()
    w.task["scope_latch"] = LATCH
    seen = len(w.calls)
    status, code, env = envelope(verb(w, action, io_word))
    assert (status, code) == (409, "SCOPE_LATCHED") and env["details"]["ways_to_clear"]
    assert len(w.calls) == seen


@pytest.mark.parametrize("action", PR_VERBS)
@pytest.mark.parametrize("mode", ["observe", "off"])
def test_the_latch_changes_no_verb_when_the_mode_is_not_enforce(world, action, mode):
    answers = []
    for held in (None, LATCH):
        w = world(mode).ready()
        w.task["scope_latch"] = held
        answers.append(verb(w, action))
    assert answers[0] == answers[1] and "SCOPE_" not in str(answers) and "INVALID_INPUT" not in str(answers)
