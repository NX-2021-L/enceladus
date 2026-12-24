"""ENC-TSK-T66-0R (lane B): the five Actions run actions on the MCP server (BRD DOC-DAA271DB76AF 5.4, 5.5, surface S2).

github.run.jobs and github.run.list (reads, one GET each on the github_integration API) and github.run.rerun,
github.run.start and github.run.dispatch (writes, one POST each on the checkout-service API). No network, no AWS, no
credential: the routes are fakes.

What these tests hold: an argument an action does not know is refused before any call, with a hint; provider, sci and
governance_hash go to the route untouched; the route's refusals come back with the rule and whose step is next; nothing
carries a token or a title or body; an answer that did not arrive is never sent twice; and there is no action, argument or
path that could approve an Environment gate.
"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest

SHARED = Path(__file__).resolve().parents[2] / "backend" / "lambda" / "shared_layer" / "python"
if str(SHARED) not in sys.path:
    sys.path.append(str(SHARED))

from mcp_server import code_read as cr  # noqa: E402
from mcp_server import desk_read as drd  # noqa: E402
from mcp_server import desk_runs as dru  # noqa: E402
from mcp_server import desk_write as dw  # noqa: E402

REPO = "NX-2021-L/enceladus"
TASK = "ENC-TSK-T66-0R"
SES = "ENC-SES-1G2"
SCI = "SCI-" + "0" * 32
GOV = "g" * 64
SHA = "b" * 40
TOKEN = "ghs_" + "Ab1" * 12


def fake_parse(record_id):
    try:
        prefix, kind, rest = record_id.split("-", 2)
        return {"ENC": "enceladus", "DVP": "devops"}[prefix], {"TSK": "task", "ISS": "issue"}[kind], record_id
    except (ValueError, KeyError):
        raise ValueError("not a record id") from None


# ------------------------------------------------------------------------------------------------------------ reads

class Get:
    def __init__(self, answer=None):
        self.calls = []
        self.answer = answer if answer is not None else (200, {"success": True, "repo": REPO, "count": 1, "jobs": [{"id": 1}]})

    def __call__(self, path, query, timeout):
        self.calls.append((path, dict(query), timeout))
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer

    def client(self):
        return drd.DeskReadClient(fetch=self)


def test_run_jobs_makes_one_get_with_the_checked_arguments():
    get = Get()
    out = get.client().read("github.run.jobs", {"repo": REPO, "run_id": "900"})
    assert out["success"] is True and get.calls == [("/run/jobs", {"repo": REPO, "run_id": "900"}, 26.0)]
    get = Get()
    get.client().read("github.run.jobs", {"repo": REPO, "job_id": 7})
    assert get.calls[0][1] == {"repo": REPO, "job_id": "7"}


def test_run_list_makes_one_get_by_ref_or_by_commit_and_may_name_a_workflow():
    for args, expect in (
        ({"repo": REPO, "ref": "v4/main"}, {"repo": REPO, "ref": "v4/main"}),
        ({"repo": REPO, "head_sha": SHA.upper()}, {"repo": REPO, "head_sha": SHA}),
        ({"repo": REPO, "ref": "v4/main", "workflow": "deploy.yml"}, {"repo": REPO, "ref": "v4/main", "workflow": "deploy.yml"}),
    ):
        get = Get(answer=(200, {"success": True, "repo": REPO, "runs": []}))
        assert get.client().read("github.run.list", args)["success"] is True
        assert get.calls == [("/run/list", expect, 20.0)]


@pytest.mark.parametrize("action,args", [
    ("github.run.jobs", {}), ("github.run.jobs", {"repo": REPO}), ("github.run.jobs", {"repo": REPO, "run_id": 1, "job_id": 2}),
    ("github.run.jobs", {"repo": REPO, "run_id": "x"}), ("github.run.jobs", {"repo": REPO, "run_id": 0}), ("github.run.jobs", {"repo": "bad", "run_id": 1}),
    ("github.run.list", {"repo": REPO}), ("github.run.list", {"repo": REPO, "ref": "v4/main", "head_sha": SHA}),
    ("github.run.list", {"repo": REPO, "head_sha": "abc"}), ("github.run.list", {"repo": REPO, "ref": "../x"}),
    ("github.run.list", {"repo": REPO, "ref": "v4/main", "workflow": "a b"}), ("github.run.list", {"repo": REPO, "ref": "-x"}),
])
def test_a_bad_read_is_refused_before_any_call(action, args):
    get = Get()
    out = get.client().read(action, args)
    assert out["success"] is False and out["error"]["code"] == "INVALID_INPUT" and not get.calls


def test_an_unknown_read_argument_is_refused_with_a_hint():
    get = Get()
    out = get.client().read("github.run.jobs", {"repo": REPO, "run": 900, "log": True})
    assert out["error"]["code"] == "UNKNOWN_ARGUMENT" and "did you mean 'run_id'" in out["error"]["message"] and not get.calls
    out = get.client().read("github.run.list", {"repo": REPO, "sha": SHA})
    assert "did you mean 'head_sha'" in out["error"]["message"] and not get.calls


def test_a_read_that_carries_a_token_is_scrubbed_a_second_time():
    get = Get(answer=(200, {"success": True, "jobs": [{"id": 1, "name": f"deploy {TOKEN}"}]}))
    out = get.client().read("github.run.jobs", {"repo": REPO, "run_id": 1})
    assert TOKEN not in json.dumps(out)


def test_a_route_refusal_keeps_its_code_and_names_the_rule():
    get = Get(answer=(404, {"success": False, "error": {"code": "REPO_NOT_REGISTERED", "message": "NX-2021-L/x is not classified"}}))
    out = get.client().read("github.run.list", {"repo": REPO, "ref": "main"})
    assert out["error"]["code"] == "REPO_NOT_REGISTERED" and "Rule:" in out["error"]["message"]


# ------------------------------------------------------------------------------------------------------------ writes

class Post:
    def __init__(self, answer=None):
        self.calls = []
        self.answer = answer if answer is not None else (200, {"success": True, "verb": "run_rerun", "repo": REPO, "run_id": 555})

    def __call__(self, path, payload, timeout):
        self.calls.append((path, dict(payload), timeout))
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer

    def client(self):
        return dru.RunWriteClient(post=self, parse_record_id=fake_parse)


def args_for(action, **over):
    base = {"record_id": TASK, "provider": SES, "sci": SCI, "governance_hash": GOV}
    if action == "github.run.dispatch":
        base.update(workflow="deploy.yml", ref="v4/main")
    else:
        base.update(run_id=555)
    base.update(over)
    return {k: v for k, v in base.items() if v is not None}


@pytest.mark.parametrize("action,verb", [("github.run.rerun", "run_rerun"), ("github.run.start", "run_start"), ("github.run.dispatch", "run_dispatch")])
def test_each_write_is_one_post_on_its_route_with_the_session_arguments_untouched(action, verb):
    post = Post(answer=(200, {"success": True, "verb": verb, "repo": REPO}))
    out = post.client().write(action, args_for(action))
    assert out["success"] is True and len(post.calls) == 1
    path, payload, timeout = post.calls[0]
    assert path == f"/enceladus/task/{TASK}/{verb}" and payload["provider"] == SES and payload["sci"] == SCI and payload["governance_hash"] == GOV
    assert timeout == dru.TIMEOUT_SECONDS[action]


def test_rerun_carries_run_id_and_failed_only_and_dispatch_carries_workflow_ref_and_inputs():
    post = Post()
    post.client().write("github.run.rerun", args_for("github.run.rerun", failed_only=False, run_id="555"))
    assert post.calls[0][1]["run_id"] == 555 and post.calls[0][1]["failed_only"] is False
    post = Post()
    post.client().write("github.run.rerun", args_for("github.run.rerun"))
    assert "failed_only" not in post.calls[0][1]  # the route's default is the failed jobs
    post = Post()
    post.client().write("github.run.dispatch", args_for("github.run.dispatch", inputs={"target": "gamma", "n": 3, "dry": True}))
    assert post.calls[0][1]["workflow"] == "deploy.yml" and post.calls[0][1]["ref"] == "v4/main" and post.calls[0][1]["inputs"] == {"target": "gamma", "n": 3, "dry": True}


@pytest.mark.parametrize("action,over", [
    ("github.run.rerun", {"run_id": 0}), ("github.run.rerun", {"run_id": "x"}), ("github.run.rerun", {"run_id": True}), ("github.run.rerun", {"run_id": None}),
    ("github.run.rerun", {"failed_only": "yes"}), ("github.run.start", {"run_id": -3}),
    ("github.run.rerun", {"io_word": "true"}), ("github.run.start", {"io_word": 1}), ("github.run.start", {"io_word": ["x"]}),
    ("github.run.dispatch", {"workflow": "a b"}), ("github.run.dispatch", {"workflow": None}), ("github.run.dispatch", {"workflow": "deploy"}),
    ("github.run.dispatch", {"ref": "c" * 40}), ("github.run.dispatch", {"ref": "../x"}), ("github.run.dispatch", {"ref": None}),
    ("github.run.dispatch", {"inputs": "x"}), ("github.run.dispatch", {"inputs": {"a": {"b": 1}}}), ("github.run.dispatch", {"inputs": {"a": None}}),
    ("github.run.dispatch", {"inputs": {"bad key": "v"}}), ("github.run.dispatch", {"inputs": {f"k{i}": "v" for i in range(26)}}),
    ("github.run.rerun", {"record_id": None}), ("github.run.rerun", {"record_id": "nonsense"}), ("github.run.rerun", {"record_id": "ENC-ISS-001"}),
    ("github.run.rerun", {"provider": None}), ("github.run.rerun", {"sci": None}),
])
def test_a_bad_write_is_refused_before_any_call(action, over):
    post = Post()
    out = post.client().write(action, args_for(action, **over))
    assert out["success"] is False and out["error"]["code"] == "INVALID_INPUT" and not post.calls


@pytest.mark.parametrize("action,name,hint", [
    ("github.run.rerun", "run", "run_id"), ("github.run.rerun", "failed", "failed_only"), ("github.run.start", "job_id", "run_id"),
    ("github.run.dispatch", "branch", "ref"), ("github.run.dispatch", "workflow_file", "workflow"), ("github.run.dispatch", "parameters", "inputs"),
    ("github.run.rerun", "session", "provider"), ("github.run.rerun", "claim", "sci"),
])
def test_an_unknown_name_is_refused_with_a_hint_and_nothing_is_sent(action, name, hint):
    post = Post()
    out = post.client().write(action, args_for(action, **{name: "x"}))
    assert out["error"]["code"] == "UNKNOWN_ARGUMENT" and f"did you mean '{hint}'" in out["error"]["message"] and not post.calls


@pytest.mark.parametrize("name", ["environment", "environment_name", "approve", "deployment", "deployment_id", "reviewers", "state", "pending", "comment"])
def test_nothing_that_names_an_environment_gate_is_accepted_by_any_write(name):
    for action in dru.RUN_WRITE_ACTIONS:
        post = Post()
        out = post.client().write(action, args_for(action, **{name: "production"}))
        assert out["error"]["code"] == "UNKNOWN_ARGUMENT" and not post.calls
    assert not any(a for a in dru.ACCEPTED_ARGS.values() for n in a if "environment" in n or "deploy" in n or "approve" in n or "review" in n)


@pytest.mark.parametrize("code,status,owner", [
    ("WRITE_VERB_NOT_ALLOWED", 403, "io"), ("CALLER_NOT_A_SESSION", 403, "caller"), ("CHECKOUT_REQUIRED", 403, "caller"),
    ("SCI_REQUIRED", 403, "caller"), ("REPO_NOT_WRITABLE", 403, "io"), ("REPO_NOT_REGISTERED", 404, "io"),
    ("ENVIRONMENT_GATE_IS_IOS", 403, "io"), ("PRODUCTION_IS_IOS", 403, "io"), ("NOT_RERUNNABLE", 409, "caller"),
    ("NOT_STARTABLE", 409, "caller"), ("NOT_ALLOWED_NOW", 409, "caller"), ("WORKFLOW_NOT_FOUND", 404, "caller"),
    ("ACTIONS_WRITE_NOT_GRANTED", 403, "io"), ("AUDIT_WRITE_FAILED", 503, "platform"), ("LEASE_CHECK_FAILED", 503, "platform"),
    ("DESK_NOT_CONFIGURED", 503, "platform"), ("NOT_FOUND", 404, "caller"), ("INVALID_INPUT", 400, "caller"),
])
def test_a_route_refusal_comes_back_with_its_code_the_rule_and_whose_step_is_next(code, status, owner):
    post = Post(answer=(status, {"success": False, "verb": "run_rerun", "code": code, "message": f"{code} happened"}))
    out = post.client().write("github.run.rerun", args_for("github.run.rerun"))
    err = out["error"]
    assert out["success"] is False and err["code"] == code and err["status"] == status
    assert "Rule:" in err["message"] and f"Next step ({owner}):" in err["message"] and len(post.calls) == 1


def test_the_environment_gate_refusal_says_in_plain_words_that_it_is_io_s():
    post = Post(answer=(403, {"success": False, "verb": "run_start", "code": "ENVIRONMENT_GATE_IS_IOS", "message": "run 9 is waiting"}))
    err = post.client().write("github.run.start", args_for("github.run.start"))["error"]
    text = err["message"]
    assert "io" in text and "never approves, rejects or reviews a deployment" in text and "the run waits" in text


def test_a_production_refusal_for_a_run_is_worded_for_runs_not_for_pull_requests():
    post = Post(answer=(403, {"success": False, "verb": "run_dispatch", "code": "PRODUCTION_IS_IOS", "message": "main is production"}))
    err = post.client().write("github.run.dispatch", args_for("github.run.dispatch", ref="main"))["error"]
    # ENC-TSK-U07: the words now say how io's word applies to a run of the production branch
    assert "head_sha you read" in err["message"] and "run_mark io_word" in err["message"] and "pull request into the production branch" not in err["message"]


def test_a_lease_refusal_keeps_the_lease_reason_in_its_details():
    post = Post(answer=(403, {"success": False, "verb": "run_rerun", "code": "WRITE_VERB_NOT_ALLOWED", "message": "need the lease", "lease_reason": "revoked"}))
    err = post.client().write("github.run.rerun", args_for("github.run.rerun"))["error"]
    assert err["details"]["lease_reason"] == "revoked" and "delivery lease" in err["message"]


def test_a_desk_internal_error_says_the_run_may_have_started_and_is_not_repeated():
    post = Post(answer=(500, {"success": False, "verb": "run_dispatch", "code": "DESK_INTERNAL", "message": "stopped"}))
    err = post.client().write("github.run.dispatch", args_for("github.run.dispatch"))["error"]
    assert err["code"] == "DESK_INTERNAL" and "github.run.list" in err["message"] and len(post.calls) == 1


def test_an_answer_that_did_not_arrive_is_unknown_and_never_sent_twice():
    post = Post(answer=dw.WriteOutcomeUnknown())
    for action in dru.RUN_WRITE_ACTIONS:
        post.calls.clear()
        out = post.client().write(action, args_for(action))
        assert out["error"]["code"] == "WRITE_OUTCOME_UNKNOWN" and "github.run.list" in out["error"]["message"] and len(post.calls) == 1


def test_a_gateway_timeout_or_an_unreadable_success_is_also_unknown():
    for answer in ((504, {"message": "Gateway Timeout"}), (200, {}), (502, {"message": "Bad Gateway"})):
        out = Post(answer=answer).client().write("github.run.rerun", args_for("github.run.rerun"))
        assert out["error"]["code"] == "WRITE_OUTCOME_UNKNOWN"


def test_no_answer_carries_a_token_a_title_or_a_body():
    post = Post(answer=(200, {"success": True, "verb": "run_dispatch", "repo": REPO, "run": {"run_id": 7, "title": "SECRET", "body": "SECRET", "note": TOKEN}}))
    out = post.client().write("github.run.dispatch", args_for("github.run.dispatch"))
    text = json.dumps(out)
    assert out["success"] is True and TOKEN not in text and "SECRET" not in text
    refusal = Post(answer=(403, {"success": False, "verb": "run_rerun", "code": "NOT_ALLOWED_NOW", "message": f"GitHub said {TOKEN}", "body": "SECRET"})).client().write(
        "github.run.rerun", args_for("github.run.rerun"))
    assert TOKEN not in json.dumps(refusal) and "SECRET" not in json.dumps(refusal)


def test_the_extra_refusal_rows_do_not_change_the_pull_request_verbs_own_wording():
    assert dw._REFUSALS["PRODUCTION_IS_IOS"][2].startswith("Do not open, update or merge a pull request into the production branch")
    assert dru.RUN_WRITE_ACTIONS == ("github.run.rerun", "github.run.start", "github.run.dispatch", "github.run.cancel")
    assert not (set(dru.VERBS.values()) & set(dw.VERBS.values()))


# ------------------------------------------------------------------------------------------------------------ the server's wiring

@pytest.fixture(scope="module")
def server():
    import importlib.util

    path = Path(__file__).resolve().parent / "server.py"
    spec = importlib.util.spec_from_file_location("enceladus_server_t66_0r", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_the_server_registers_all_five_actions_under_the_right_tool_and_audits_the_writes(server):
    from mcp_server.actions import ActionFeatureFlags, build_action_registries

    flags = ActionFeatureFlags(**{f: True for f in ActionFeatureFlags.__dataclass_fields__})
    search_registry, _coordination, execute_registry = build_action_registries(flags)
    expected = {
        "github.run.jobs": (search_registry, "github_run_jobs", server._github_run_jobs),
        "github.run.list": (search_registry, "github_run_list", server._github_run_list),
        "github.run.rerun": (execute_registry, "github_run_rerun", server._github_run_rerun),
        "github.run.start": (execute_registry, "github_run_start", server._github_run_start),
        "github.run.dispatch": (execute_registry, "github_run_dispatch", server._github_run_dispatch),
    }
    for action, (registry, tool, handler) in expected.items():
        assert action in registry, action
        assert server._TOOL_HANDLERS[tool] is handler, tool
    other = {"github.run.jobs": execute_registry, "github.run.list": execute_registry, "github.run.rerun": search_registry,
             "github.run.start": search_registry, "github.run.dispatch": search_registry}
    assert not any(action in registry for action, registry in other.items())  # reads only under search, writes only under execute
    assert {"github_run_rerun", "github_run_start", "github_run_dispatch"} <= set(server.WRITE_AUDIT_TOOLS)
    assert not ({"github_run_jobs", "github_run_list"} & set(server.WRITE_AUDIT_TOOLS))


def test_a_write_without_a_governance_hash_is_stopped_before_the_client(server, monkeypatch):
    monkeypatch.setattr(server, "_run_write_client", lambda: (_ for _ in ()).throw(AssertionError("the client must not be reached")))
    for handler in (server._github_run_rerun, server._github_run_start, server._github_run_dispatch):
        out = asyncio.run(handler({"record_id": TASK, "provider": SES, "sci": SCI}))
        assert out and "governance" in out[0].text.lower()


# ------------------------------------------------------------------------------------------ the four guards (coordination review)

@pytest.mark.parametrize("code,status,owner", [("WORKFLOW_IS_IOS", 403, "io"), ("FORK_RUN_IS_IOS", 403, "io"), ("STALE_RUN", 409, "caller")])
def test_the_new_refusals_come_back_with_their_code_the_rule_and_whose_step_is_next(code, status, owner):
    post = Post(answer=(status, {"success": False, "verb": "run_dispatch", "code": code, "message": f"{code} happened"}))
    err = post.client().write("github.run.dispatch", args_for("github.run.dispatch"))["error"]
    assert err["code"] == code and err["status"] == status and "Rule:" in err["message"] and f"Next step ({owner}):" in err["message"]


def test_workflow_is_ios_says_io_runs_those_workflows_himself():
    post = Post(answer=(403, {"success": False, "verb": "run_dispatch", "code": "WORKFLOW_IS_IOS", "message": "x"}))
    text = post.client().write("github.run.dispatch", args_for("github.run.dispatch"))["error"]["message"]
    assert "IAM" in text and "io runs them himself" in text and "dry_run true" in text


def test_io_word_is_sent_as_true_only_on_start_rerun_cancel_and_dispatch():
    for action in ("github.run.rerun", "github.run.start", "github.run.cancel"):
        post = Post()
        post.client().write(action, args_for(action, io_word=True))
        assert post.calls[0][1]["io_word"] is True
        post = Post()
        post.client().write(action, args_for(action, io_word=False))
        assert "io_word" not in post.calls[0][1]  # false is the same as not saying it
        post = Post()
        post.client().write(action, args_for(action))
        assert "io_word" not in post.calls[0][1]
    # ENC-TSK-U07: a dispatch on the production branch takes io_word with head_sha; the route judges the rest
    post = Post()
    post.client().write("github.run.dispatch", args_for("github.run.dispatch", ref="main", io_word=True, head_sha="A" * 40))
    assert post.calls[0][1]["io_word"] is True and post.calls[0][1]["head_sha"] == "a" * 40
    post = Post()
    out = post.client().write("github.run.dispatch", args_for("github.run.dispatch", io_word="yes"))
    assert out["error"]["code"] == "INVALID_INPUT" and not post.calls
    post = Post()
    out = post.client().write("github.run.cancel", args_for("github.run.cancel", head_sha="short"))
    assert out["error"]["code"] == "INVALID_INPUT" and not post.calls


def test_a_production_refusal_tells_how_io_word_applies_on_every_run_verb():
    answer = (403, {"success": False, "verb": "run_start", "code": "PRODUCTION_IS_IOS", "message": "main is production"})
    for action in ("github.run.rerun", "github.run.start", "github.run.dispatch", "github.run.cancel"):
        text = Post(answer=answer).client().write(action, args_for(action))["error"]["message"]
        assert "io_word true" in text and "head_sha" in text and "never touched" in text


def test_the_schema_offers_io_word_on_every_run_write_and_head_sha_where_the_production_branch_is_in_play():
    from mcp_server.action_schemas import ACTION_INPUT_SCHEMAS

    for tool in ("github_run_rerun", "github_run_start", "github_run_dispatch", "github_run_cancel"):
        props = ACTION_INPUT_SCHEMAS[tool]["properties"]
        assert props["io_word"]["type"] == "boolean" and "io_word" not in ACTION_INPUT_SCHEMAS[tool]["required"]
    for tool in ("github_run_rerun", "github_run_dispatch", "github_run_cancel"):
        assert ACTION_INPUT_SCHEMAS[tool]["properties"]["head_sha"]["type"] == "string"


# ------------------------------------------------------------------------------------------ include_body and log_tail

def test_include_body_goes_to_the_route_only_when_true_and_the_default_query_is_unchanged():
    get = Get(answer=(200, {"success": True, "repo": REPO}))
    get.client().read("github.pr.status", {"repo": REPO, "number": 7})
    get.client().read("github.pr.status", {"repo": REPO, "number": 7, "include_body": False})
    get.client().read("github.pr.status", {"repo": REPO, "number": 7, "include_body": True})
    assert get.calls[0][1] == {"repo": REPO, "number": "7"} and get.calls[1][1] == {"repo": REPO, "number": "7"}
    assert get.calls[2][1] == {"repo": REPO, "number": "7", "include_body": "true"} and get.calls[0][2] == 20.0


def test_log_tail_goes_to_the_route_only_with_job_id_and_only_when_true():
    get = Get()
    get.client().read("github.run.jobs", {"repo": REPO, "job_id": 7})
    get.client().read("github.run.jobs", {"repo": REPO, "job_id": 7, "log_tail": True})
    assert get.calls[0][1] == {"repo": REPO, "job_id": "7"} and get.calls[1][1] == {"repo": REPO, "job_id": "7", "log_tail": "true"}
    out = get.client().read("github.run.jobs", {"repo": REPO, "run_id": 7, "log_tail": True})
    assert out["error"]["code"] == "INVALID_INPUT" and "job_id" in out["error"]["message"] and len(get.calls) == 2


@pytest.mark.parametrize("action,args,name", [
    ("github.pr.status", {"repo": REPO, "number": 7, "include_body": "yes"}, "include_body"),
    ("github.run.jobs", {"repo": REPO, "job_id": 7, "log_tail": 1}, "log_tail"),
])
def test_a_non_boolean_flag_is_refused_before_any_call(action, args, name):
    get = Get()
    out = get.client().read(action, args)
    assert out["error"]["code"] == "INVALID_INPUT" and name in out["error"]["message"] and not get.calls


def test_the_flags_belong_to_their_own_action_only():
    get = Get()
    for action, args in (("github.run.list", {"repo": REPO, "ref": "v4/main", "log_tail": True}), ("github.pr.list", {"repo": REPO, "include_body": True}),
                         ("github.ci.failure", {"repo": REPO, "number": 7, "include_body": True}), ("github.run.jobs", {"repo": REPO, "job_id": 7, "include_body": True})):
        out = get.client().read(action, args)
        assert out["error"]["code"] == "UNKNOWN_ARGUMENT", action
    assert not get.calls


def test_a_body_answer_is_scrubbed_again_and_a_write_answer_still_has_no_title_or_body():
    get = Get(answer=(200, {"success": True, "repo": REPO, "body": f"token {TOKEN}", "review_state": "approved"}))
    out = get.client().read("github.pr.status", {"repo": REPO, "number": 7, "include_body": True})
    assert TOKEN not in json.dumps(out) and out["review_state"] == "approved"
    post = Post(answer=(200, {"success": True, "verb": "run_rerun", "repo": REPO, "title": "SECRET", "body": "SECRET"}))
    assert "SECRET" not in json.dumps(post.client().write("github.run.rerun", args_for("github.run.rerun")))


def test_the_schemas_offer_the_two_flags_as_optional_booleans():
    from mcp_server.action_schemas import ACTION_INPUT_SCHEMAS

    for tool, flag in (("github_pr_status", "include_body"), ("github_run_jobs", "log_tail")):
        schema = ACTION_INPUT_SCHEMAS[tool]
        assert schema["properties"][flag]["type"] == "boolean" and flag not in schema.get("required", [])


@pytest.mark.parametrize("ref", ["refs/heads/main", "heads/main", "tags/v1"])
def test_a_qualified_ref_is_refused_before_any_call_by_dispatch_and_run_list(ref):
    post = Post()
    out = post.client().write("github.run.dispatch", args_for("github.run.dispatch", ref=ref))
    assert out["error"]["code"] == "INVALID_INPUT" and "bare branch or tag name" in out["error"]["message"] and not post.calls
    get = Get()
    out = get.client().read("github.run.list", {"repo": REPO, "ref": ref})
    assert out["error"]["code"] == "INVALID_INPUT" and "bare branch or tag name" in out["error"]["message"] and not get.calls
