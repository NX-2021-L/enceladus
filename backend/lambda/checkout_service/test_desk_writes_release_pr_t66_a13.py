"""ENC-ISS-A13: github.pr.open takes over the pull request a release bot opened, and no other.

Same fakes as test_desk_writes_pr_text_t66_0q.py (no network, no AWS, every value synthetic).
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "shared_layer", "python"))

import desk_writes as dw  # noqa: E402
from test_desk_writes_pr_text_t66_0q import OLD, OTHER, PEnv, first_cci  # noqa: E402
from test_desk_writes_t66_0b import CCI, HEAD2, NO_LEASE, PROJECT, SES, SHA, TASK, body, task  # noqa: E402

KIT = "NX-2021-L/finance"  # a registered repo with one trunk, as a kit repo is
BRANCH = "changeset-release/main"
BOT = {"login": "github-actions[bot]", "type": "Bot"}
NOTES = "This PR was opened by the release action.\n\n# Releases\n\n## kit/ui@1.2.0\n\n### Minor Changes\n\n-   a1b2c3d: New button"


def release_pr(**over):
    pr = {
        "number": 391, "html_url": "https://github.example/pr/391", "state": "open", "draft": False, "merged": False,
        "title": "chore: version packages", "body": NOTES, "user": dict(BOT),
        "head": {"ref": BRANCH, "sha": SHA, "repo": {"full_name": KIT}},
        "base": {"ref": "main", "repo": {"full_name": KIT, "default_branch": "main"}},
    }
    pr.update(over)
    return pr


def kit_env(pr=None, **task_over):
    task_over.setdefault("status", "committed")
    pr = pr or release_pr()
    return PEnv(
        task=task(deploy_target="prod", github_repo=KIT, **task_over), open_prs=[pr], pr=pr, branches=[{"name": BRANCH}],
        default_branch="main", lease_body={},
    )


def open_(env, **over):
    return dw.run("pr_open", env.deps(lease_repos=NO_LEASE), PROJECT, TASK, body(pr_number=None, **over))


def test_the_release_bots_pull_request_gets_the_tasks_cci_and_keeps_the_bots_text():
    env = kit_env()
    st, out = open_(env)
    assert st == 200 and out["adopted"] is True and out["created"] is False and "refreshed" not in out
    assert out["pr"]["number"] == 391 and out["task"] == {"id": TASK, "status": "pr"}
    assert len(env.patches) == 1 and set(env.patches[0]) == {"body"}  # the bot finds its pull request by branch; the title stays
    text = env.patches[0]["body"]
    assert text.startswith(dw.BLOCK_BEGIN) and first_cci(text) == CCI and text.count("CCI-") == 1
    assert text.split(dw.BLOCK_END, 1)[1].strip() == NOTES
    assert not [c for c in env.calls if c[0] in ("POST", "PUT")]  # nothing created, merged or labelled
    assert all("workflows" not in c[2] for c in env.calls)
    assert [a["target_status"] for a in env.advances] == ["pr"]


@pytest.mark.parametrize("why,change", [
    ("a person opened it", dict(user={"login": "someone", "type": "User"})),
    ("a person who took the bot's name", dict(user={"login": "github-actions[bot]", "type": "User"})),
    ("another bot", dict(user={"login": "dependabot[bot]", "type": "Bot"})),
    ("no author", dict(user=None)),
    ("another branch", dict(head={"ref": "agent/x", "sha": SHA, "repo": {"full_name": KIT}})),
    ("the release branch of another base", dict(head={"ref": "changeset-release/next", "sha": SHA, "repo": {"full_name": KIT}})),
    ("a branch that only starts like it", dict(head={"ref": BRANCH + "-x", "sha": SHA, "repo": {"full_name": KIT}})),
    ("another base", dict(base={"ref": "next", "repo": {"full_name": KIT, "default_branch": "main"}})),
    ("a head that is not the task's commit", dict(head={"ref": BRANCH, "sha": HEAD2, "repo": {"full_name": KIT}})),
    ("a fork", dict(head={"ref": BRANCH, "sha": SHA, "repo": {"full_name": "someone/fork"}})),
    ("a fork that is gone", dict(head={"ref": BRANCH, "sha": SHA, "repo": None})),
    ("another task's CCI", dict(body=NOTES + "\n\nCommit-complete: " + OTHER)),
    ("a CCI nobody issued", dict(body="CCI-" + "7" * 32)),
    ("closed", dict(state="closed")),
])
def test_every_other_pull_request_stays_refused_and_untouched(why, change):
    env = kit_env(release_pr(**change))
    st, out = open_(env)
    assert st == 409 and out["code"] == "PR_EXISTS", why
    assert not env.patches and not env.advances, why


def test_the_bot_rewrote_the_body_and_the_same_task_puts_its_cci_back():
    env = kit_env(status="pr")  # already at pr; the bot's rewrite dropped the block, the head is still the task's commit
    st, out = open_(env)
    assert st == 200 and out["adopted"] is True and first_cci(env.patches[0]["body"]) == CCI
    assert env.advances == []


def test_the_bot_moved_the_head_and_the_task_must_validate_the_new_one_first():
    moved = release_pr(head={"ref": BRANCH, "sha": HEAD2, "repo": {"full_name": KIT}})
    env = kit_env(moved)
    env.branches = []  # GitHub: no branch ends at the task's old commit any more
    st, out = open_(env)
    assert st == 409 and out["code"] == "NOT_COMMITTED" and not env.patches
    env = kit_env(moved, commit_sha=HEAD2)  # committed again with the new head
    st, out = open_(env)
    assert st == 200 and out["adopted"] is True


def test_a_second_call_writes_nothing_and_an_older_cci_of_the_task_is_refreshed_as_before():
    env = kit_env()
    open_(env)
    held = release_pr(body=env.patches[0]["body"])
    env = kit_env(held, status="pr")
    st, out = open_(env)
    assert st == 200 and out["resumed"] is True and "adopted" not in out and not env.patches
    history = [{"description": f"Field 'commit_complete_id' set to '{OLD}' [provider={SES}]", "status": "worklog"}]
    env = kit_env(release_pr(body=held["body"].replace(CCI, OLD)), history=history)
    st, out = open_(env)
    assert st == 200 and out["refreshed"] is True and "adopted" not in out
    assert first_cci(env.patches[0]["body"]) == CCI and NOTES in env.patches[0]["body"]


def test_a_failed_write_is_an_error_and_the_task_does_not_advance():
    env = kit_env()
    env.patch_status = 403
    st, out = open_(env)
    assert st >= 400 and not out.get("success") and env.advances == []


def test_no_other_verb_takes_over_a_release_pull_request():
    for verb in ("pr_update", "pr_close", "pr_reopen", "pr_merge", "pr_update_branch"):
        env = kit_env()
        st, out = dw.run(verb, env.deps(lease_repos=NO_LEASE), PROJECT, TASK, body(pr_number=391))
        assert st == 403 and out["code"] == "PR_NOT_THIS_TASKS" and not env.patches, verb


def test_the_production_branch_of_a_repo_with_a_working_branch_is_still_ios():
    env = PEnv(task=task(deploy_target="prod"), open_prs=[release_pr()], branches=[{"name": BRANCH}])
    st, out = dw.run("pr_open", env.deps(), PROJECT, TASK, body(pr_number=None))
    assert st == 403 and out["code"] == "PRODUCTION_IS_IOS" and not env.patches
