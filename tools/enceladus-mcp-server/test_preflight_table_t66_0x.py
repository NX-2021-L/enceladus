"""ENC-TSK-T66-0X: the tracker.validation_rules preflight answers from the table the live path enforces.

The preflight said ``deploy-init -> deploy-success`` was an invalid transition while the same ``checkout.advance`` went
through: its own copy of the lifecycle was the one from before ENC-FTR-035 (``committed -> pushed -> merged-main ->
deployed``), and it knew nothing of a task's arc. The MCP server cannot import the Lambdas, so it keeps a mirror
(mcp_server/lifecycle_table.py) and THIS test is what holds the mirror to the real tables: tracker_mutation,
lifecycle_service and checkout_service are read from source (no AWS, no import side effects), and every record type, every
arc and every pair of statuses is judged both ways. A change to one table without the other fails here.

Reads only. No network, no AWS, no credential.
"""
from __future__ import annotations

import ast
import asyncio
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, Set

import pytest

HERE = Path(__file__).resolve().parent
LAMBDA = HERE.parents[1] / "backend" / "lambda"
SHARED = LAMBDA / "shared_layer" / "python"
if str(SHARED) not in sys.path:
    sys.path.append(str(SHARED))

from mcp_server import lifecycle_table as lt  # noqa: E402


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def _literal(path: Path, name: str):
    """A module-level table, read from source: the value is a literal, so nothing is imported or run."""
    tree = ast.parse(path.read_text())
    for node in tree.body:
        target = None
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            target, value = node.targets[0].id, node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            target, value = node.target.id, node.value
        if target == name:
            return ast.literal_eval(value)
    raise AssertionError(f"{name} is not a module-level literal in {path}")


TRACKER_SRC = LAMBDA / "tracker_mutation" / "lambda_function.py"
LIFECYCLE_SRC = LAMBDA / "lifecycle_service" / "lambda_function.py"
MATRIX = _load("t66_0x_checkout_matrix", LAMBDA / "checkout_service" / "transition_type_matrix.py")
GAPS = _load("t66_0x_checkout_gaps", LAMBDA / "checkout_service" / "mcp_lifecycle_gaps.py")

TRACKER_VALID = _literal(TRACKER_SRC, "_VALID_TRANSITIONS")
TRACKER_REVERT = _literal(TRACKER_SRC, "_REVERT_TRANSITIONS")
LIFECYCLE_VALID = _literal(LIFECYCLE_SRC, "_VALID_TRANSITIONS")
LIFECYCLE_REVERT = _literal(LIFECYCLE_SRC, "_REVERT_TRANSITIONS")


def _tracker_shortcuts() -> Dict[str, tuple]:
    """The arc shortcuts tracker_mutation adds for a checkout-service request, read from its source."""
    src = TRACKER_SRC.read_text()
    found: Dict[str, tuple] = {}
    pattern = re.compile(
        r'task_tt == "(?P<arc>\w+)" and current_status == "(?P<cur>[\w-]+)":\s*(?:#[^\n]*\n\s*)*'
        r'valid_next = valid_next \| \{"(?P<tgt>[\w-]+)"\}'
    )
    for m in pattern.finditer(src):
        found[m.group("arc")] = (m.group("cur"), m.group("tgt"))
    return found


def _statuses() -> Set[str]:
    out: Set[str] = {"pushed", "bogus", "superseded"}
    for table in (TRACKER_VALID, TRACKER_REVERT):
        for graph in table.values():
            for cur, nxt in graph.items():
                out.add(cur)
                out |= set(nxt)
    for statuses in MATRIX.ALLOWED_TRANSITIONS_BY_TYPE.values():
        out |= set(statuses)
    out |= {"coding-updates", "deployed"}
    return out


# ---------------------------------------------------------------------------
# 1. The mirror equals the real tables
# ---------------------------------------------------------------------------

def test_the_mirror_forward_table_is_the_trackers_for_every_record_type():
    assert lt.VALID_TRANSITIONS == TRACKER_VALID


def test_the_mirror_revert_table_is_the_trackers_for_every_record_type():
    assert lt.REVERT_TRANSITIONS == TRACKER_REVERT


def test_the_lifecycle_service_table_is_the_trackers_too():
    assert LIFECYCLE_VALID == TRACKER_VALID
    assert LIFECYCLE_REVERT == TRACKER_REVERT


def test_the_arc_statuses_are_the_checkout_services_for_every_arc():
    assert {k: list(v) for k, v in lt.ARC_STATUSES.items()} == {k: list(v) for k, v in MATRIX.ALLOWED_TRANSITIONS_BY_TYPE.items()}
    assert set(lt.ARC_STATUSES) == set(MATRIX.VALID_TRANSITION_TYPES)


def test_the_arc_shortcuts_are_the_ones_the_tracker_adds_for_a_checkout_request():
    assert _tracker_shortcuts() == lt.ARC_SHORTCUTS


def test_the_non_forward_moves_are_the_checkout_services_own():
    assert {k: tuple(v) for k, v in GAPS.REVERT_TARGETS.items()} == lt.REVERT_TARGETS
    assert GAPS.REENTRY_TARGET == lt.REENTRY_TARGET


def test_every_copy_of_the_arc_matrix_is_the_same():
    """checkout_service, lifecycle_service and tracker_mutation each carry transition_type_matrix.py; none may drift."""
    copies = sorted(LAMBDA.glob("*/transition_type_matrix.py"))
    assert len(copies) >= 2
    for path in copies:
        other = _load("t66_0x_matrix_" + path.parent.name, path)
        assert other.ALLOWED_TRANSITIONS_BY_TYPE == MATRIX.ALLOWED_TRANSITIONS_BY_TYPE, path
        assert other.VALID_TRANSITION_TYPES == MATRIX.VALID_TRANSITION_TYPES, path


def test_the_default_arc_is_the_checkout_services_default():
    src = (LAMBDA / "checkout_service" / "lambda_function.py").read_text()
    assert f'(task.get("transition_type") or "{lt.DEFAULT_ARC}")' in src


def test_the_evidence_keys_are_the_matrixs_for_every_arc():
    assert lt.DEPLOY_SUCCESS_KEY == {k: v["evidence_key"] for k, v in MATRIX.DEPLOY_SUCCESS_EVIDENCE.items()}
    assert lt.CLOSED_KEY == {k: v["evidence_key"] for k, v in MATRIX.CLOSED_EVIDENCE.items()}


# ---------------------------------------------------------------------------
# 2. Every record type x every arc x every pair of statuses: the preflight and the live path agree
# ---------------------------------------------------------------------------

def _live_verdict(record_type: str, cur: str, tgt: str, arc: str) -> bool:
    """What the live path decides, built from the REAL tables and the checkout service's own classify()."""
    if cur == tgt:
        return True
    if record_type == "task":
        nonforward = GAPS.classify(cur, tgt, arc, MATRIX.ALLOWED_TRANSITIONS_BY_TYPE)
        if nonforward is None and tgt != "in-progress" and tgt not in MATRIX.ALLOWED_TRANSITIONS_BY_TYPE.get(arc, []):
            return False
    forward = set(TRACKER_VALID.get(record_type, {}).get(cur, set()))
    shortcut = _tracker_shortcuts().get(arc)
    if record_type == "task" and shortcut and shortcut[0] == cur:
        forward.add(shortcut[1])
    back = set(TRACKER_REVERT.get(record_type, {}).get(cur, set()))
    return tgt in forward or tgt in back


@pytest.mark.parametrize("record_type", sorted(TRACKER_VALID))
def test_the_preflight_agrees_with_the_live_path_for_every_arc_and_pair_of_statuses(record_type):
    statuses = sorted(_statuses())
    arcs = sorted(MATRIX.ALLOWED_TRANSITIONS_BY_TYPE) if record_type == "task" else [None]
    checked = 0
    for arc in arcs:
        for cur in statuses:
            for tgt in statuses:
                got = lt.judge(record_type, cur, tgt, arc)["allowed"]
                want = _live_verdict(record_type, cur, tgt, arc)
                assert got == want, f"{record_type} {arc}: {cur} -> {tgt}: preflight {got}, live path {want}"
                checked += 1
    assert checked >= len(statuses) ** 2


def test_the_move_that_was_wrongly_called_invalid_is_valid_on_every_deploy_arc():
    for arc in ("github_pr_deploy", "lambda_deploy", "web_deploy"):
        verdict = lt.judge("task", "deploy-init", "deploy-success", arc)
        assert verdict["allowed"] is True and verdict["kind"] == "forward", arc


def test_the_statuses_from_before_ftr_035_are_no_longer_a_path():
    assert lt.judge("task", "committed", "pushed", "github_pr_deploy")["allowed"] is False
    assert lt.judge("task", "merged-main", "deployed", "github_pr_deploy")["allowed"] is False
    assert lt.judge("task", "committed", "pr", "github_pr_deploy")["allowed"] is True


def test_a_task_is_judged_by_its_own_arc():
    assert lt.judge("task", "coding-complete", "closed", "no_code")["allowed"] is True
    assert lt.judge("task", "coding-complete", "closed", "github_pr_deploy")["allowed"] is False
    assert lt.judge("task", "merged-main", "closed", "code_only")["allowed"] is True
    assert lt.judge("task", "merged-main", "closed", "github_pr_deploy")["allowed"] is False
    assert lt.judge("task", "merged-main", "deploy-init", "code_only")["allowed"] is False  # the arc has no deploy stages


def test_the_re_entry_and_the_backward_moves_need_a_reason_and_are_named():
    assert lt.judge("task", "deploy-success", "coding-updates", "github_pr_deploy")["kind"] == "reentry"
    assert lt.judge("task", "deploy-success", "coding-updates", "code_only")["allowed"] is False
    assert lt.judge("task", "pr", "committed", "github_pr_deploy")["kind"] == "revert"
    assert "revert_reason" in " ".join(lt.judge("task", "pr", "committed", "github_pr_deploy")["reasons"])


def test_the_forward_path_to_closed_is_the_whole_arc():
    assert lt.path_to_terminal("task", "open", "closed", "github_pr_deploy") == [
        "in-progress", "coding-complete", "committed", "pr", "merged-main", "deploy-init", "deploy-success", "closed"]
    assert lt.path_to_terminal("task", "open", "closed", "no_code") == ["in-progress", "coding-complete", "closed"]
    assert lt.path_to_terminal("task", "open", "closed", "code_only") == ["in-progress", "coding-complete", "committed", "pr", "merged-main", "closed"]


def test_a_missing_or_unknown_transition_type_is_the_default_arc_as_it_is_at_checkout():
    assert lt.arc_of({}) == "github_pr_deploy"
    assert lt.arc_of({"transition_type": "nonsense"}) == "github_pr_deploy"
    assert lt.arc_of({"transition_type": " NO_CODE "}) == "no_code"


# ---------------------------------------------------------------------------
# 3. The tool itself answers from it
# ---------------------------------------------------------------------------

@pytest.fixture()
def server_module(monkeypatch):
    sys.path.insert(0, str(HERE))
    import server  # noqa: WPS433

    return server


def _run_rules(server_module, monkeypatch, record: Dict[str, Any], **args):
    monkeypatch.setattr(server_module, "_resolve_prefix", lambda prefix: "enceladus")
    monkeypatch.setattr(server_module, "_tracker_api_request", lambda *a, **k: {"record": record})
    monkeypatch.setattr(server_module, "_governance_api_request", lambda *a, **k: {"error": "not needed"})
    out = asyncio.run(server_module._tracker_validation_rules({"record_id": record["record_id"], "include_dictionary": False, **args}))
    return json.loads(out[0].text)


def _task(status: str, **extra: Any) -> Dict[str, Any]:
    base = {
        "record_id": "ENC-TSK-T66-0X", "status": status, "transition_type": "github_pr_deploy",
        "active_agent_session": True, "active_agent_session_id": "ENC-SES-TST", "checkout_state": "checked_out",
    }
    base.update(extra)
    return base


def test_the_tool_says_deploy_init_to_deploy_success_is_allowed(server_module, monkeypatch):
    res = _run_rules(server_module, monkeypatch, _task("deploy-init"), target_status="deploy-success", provider="ENC-SES-TST")
    assert res["preflight"]["allowed"] is True, res["preflight"]
    assert res["status_rules"]["valid_forward"] == ["deploy-success"]
    assert res["status_rules"]["valid_revert"] == ["merged-main"]
    assert res["status_rules"]["path_to_terminal"] == ["deploy-success", "closed"]
    req = res["status_rules"]["requirements"]
    assert req["transition_type"] == "github_pr_deploy"
    assert req["transition_evidence_requirements"]["deploy-success"]["required"] == ["transition_evidence.deploy_evidence"]
    assert req["transition_evidence_requirements"]["merged-main"]["required"] == [
        "transition_evidence.pr_id", "transition_evidence.merged_at"]


def test_the_tool_answers_for_the_tasks_own_arc(server_module, monkeypatch):
    res = _run_rules(server_module, monkeypatch, _task("coding-complete", transition_type="no_code"),
                     target_status="closed", provider="ENC-SES-TST")
    assert res["preflight"]["allowed"] is True, res["preflight"]
    assert res["status_rules"]["path_to_terminal"] == ["closed"]
    res = _run_rules(server_module, monkeypatch, _task("coding-complete"), target_status="closed", provider="ENC-SES-TST")
    assert res["preflight"]["allowed"] is False
    reasons = " ".join(res["preflight"]["reasons"])
    assert "Invalid transition from 'coding-complete' to 'closed' for a 'github_pr_deploy' task" in reasons
    assert "Forward: ['committed']" in reasons


def test_the_tool_keeps_its_checkout_and_provider_checks(server_module, monkeypatch):
    res = _run_rules(server_module, monkeypatch, _task("deploy-init", active_agent_session=False, active_agent_session_id=""),
                     target_status="deploy-success", provider="ENC-SES-TST")
    assert res["preflight"]["allowed"] is False
    assert any("active checkout" in r for r in res["preflight"]["reasons"])
    res = _run_rules(server_module, monkeypatch, _task("deploy-init"), target_status="deploy-success")
    assert res["preflight"]["allowed"] is False and any("provider" in r for r in res["preflight"]["reasons"])


def test_the_tool_answers_for_every_record_type_it_has_a_table_for(server_module, monkeypatch):
    for rtype, status, target in (("lesson", "draft", "proposed"), ("plan", "drafted", "started"), ("issue", "open", "closed"), ("feature", "planned", "in-progress")):
        rec = {"record_id": {"lesson": "ENC-LSN-001", "plan": "ENC-PLN-001", "issue": "ENC-ISS-001", "feature": "ENC-FTR-001"}[rtype], "status": status}
        res = _run_rules(server_module, monkeypatch, rec, target_status=target)
        assert res["preflight"]["allowed"] is True, (rtype, res["preflight"])


def test_the_tool_never_writes(server_module, monkeypatch):
    calls = []

    def spy(method, path, *a, **k):
        calls.append(method)
        return {"record": _task("deploy-init")}

    monkeypatch.setattr(server_module, "_resolve_prefix", lambda prefix: "enceladus")
    monkeypatch.setattr(server_module, "_tracker_api_request", spy)
    monkeypatch.setattr(server_module, "_governance_api_request", lambda *a, **k: {"error": "x"})
    asyncio.run(server_module._tracker_validation_rules({"record_id": "ENC-TSK-T66-0X", "target_status": "deploy-success", "provider": "ENC-SES-TST", "include_dictionary": False}))
    assert calls == ["GET"]
