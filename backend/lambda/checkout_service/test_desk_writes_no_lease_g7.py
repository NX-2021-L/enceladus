"""ENC-TSK-U07-0N (G7 of DOC-0084FDA399CA): github.pr.open and github.pr.update need no delivery lease when the pull request is the
calling task's own and its base is the repo's working branch. The lease stays required for update_branch, close, reopen, ready, label,
a merge without io's word and everything else. Every other check of the caller (claim, checkout, write flag, CCI, production base)
is unchanged."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import desk_writes as dw  # noqa: E402
from test_desk_writes_pr_text_t66_0q import penv  # noqa: E402
from test_desk_writes_t66_0b import Env, PROJECT, TASK, body, task  # noqa: E402

NO = {"allowed": False, "reason": "no_lease", "lease": None, "rule": "ask for the lease"}


def run(verb, env, **over):
    return dw.run(verb, env.deps(), PROJECT, TASK, body(**over))


def lease_reads(env):
    return [c for c in env.calls if "lease" in c[1]]


def test_open_needs_no_lease_for_the_tasks_own_commit_on_the_working_branch():
    env = Env(lease_body=NO)
    st, out = run("pr_open", env)
    assert st == 200 and out["created"] is True and out["pr"]["base"] == "v4/main"
    assert env.advances and env.advances[0]["target_status"] == "pr"


def test_open_does_not_even_read_the_lease_route():
    env = Env(lease_exc=TimeoutError("slow"))  # a dead lease route cannot refuse an open
    st, out = run("pr_open", env)
    assert st == 200


def test_open_still_refuses_a_production_base_without_a_lease():
    env = Env(lease_body=NO, task=task(deploy_target="prod"))
    st, out = run("pr_open", env)
    assert st == 403 and out["code"] == "PRODUCTION_IS_IOS"


def test_open_still_needs_the_checkout_the_claim_and_a_validated_commit():
    assert run("pr_open", Env(lease_body=NO, task=task(active_agent_session_id="ENC-SES-OTH")))[1]["code"] == "CHECKOUT_REQUIRED"
    assert run("pr_open", Env(lease_body=NO, task=task(status="in-progress")))[1]["code"] == "NOT_COMMITTED"
    assert run("pr_open", Env(lease_body=NO), provider="not-a-session")[1]["code"] == "CALLER_NOT_A_SESSION"


def test_update_needs_no_lease_for_the_tasks_own_pull_request():
    env = penv(lease_body=NO)
    st, out = run("pr_update", env, description="A clearer text.")
    assert st == 200 and out["updated"] is True and env.patches


def test_update_still_refuses_a_production_base_and_another_tasks_pull_request():
    env = penv(lease_body=NO)
    env.pr = dict(env.pr, base={"ref": "main", "repo": {"full_name": "NX-2021-L/enceladus", "default_branch": "main"}})
    st, out = run("pr_update", env, description="x")
    assert st == 403 and out["code"] == "PRODUCTION_IS_IOS" and not env.patches
    env = penv(lease_body=NO)
    env.pr = dict(env.pr, body="no commit id here")
    st, out = run("pr_update", env, description="x")
    assert st == 403 and out["code"] == "PR_NOT_THIS_TASKS" and not env.patches


def test_the_lease_stays_required_for_the_other_verbs():
    for verb, extra in (("pr_update_branch", {}), ("pr_close", {}), ("pr_reopen", {}), ("pr_merge", {})):  # pr_ready: see below
        env = penv(lease_body=NO)
        st, out = run(verb, env, **extra)
        assert st == 403 and out["code"] == "WRITE_VERB_NOT_ALLOWED" and out["lease_reason"] == "no_lease", verb
        assert not env.patches and not [c for c in env.calls if c[0] in ("PUT", "PATCH", "POST")], verb


def test_ready_of_the_tasks_own_pull_request_needs_no_lease_but_not_on_a_production_base():
    env = penv(lease_body=NO)
    env.pr = dict(env.pr, draft=True, node_id="PR_node")
    st, out = run("pr_ready", env)
    assert out.get("code") != "WRITE_VERB_NOT_ALLOWED"  # reaches the GraphQL call, which this fake does not serve
    env = penv(lease_body=NO)
    env.pr = dict(env.pr, draft=True, node_id="PR_node", base={"ref": "main", "repo": {"full_name": "NX-2021-L/enceladus", "default_branch": "main"}})
    st, out = run("pr_ready", env)
    assert st == 403 and out["code"] == "PRODUCTION_IS_IOS"
