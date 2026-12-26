#!/usr/bin/env python3
"""Tests for tools/env_parity_gate.py — ENC-TSK-H18 (ENC-PLN-048 Objective 2).

Proves fail-closed exit, the documented-waiver suppression (recorded, not
silent), and advisory warn-without-fail. Uses synthetic templates so the tests
stay stable when the real 02-compute.yaml is later remediated.

    python3 tools/test_env_parity_gate.py
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import env_parity_gate as gate  # noqa: E402

SYNTH_TEMPLATE = """
AWSTemplateFormatVersion: '2010-09-09'
Resources:
  A:
    Type: AWS::Lambda::Function
    Properties:
      FunctionName: fn-a
      Environment:
        Variables:
          PRESENT: ok
  B:
    Type: AWS::Lambda::Function
    Properties:
      FunctionName: fn-b
      Environment:
        Variables:
          PRESENT: ok
          ALSO: ok
"""


def _write(tmp: Path, name: str, content: str) -> Path:
    p = tmp / name
    p.write_text(content)
    return p


def _registry(tmp: Path, mapping: dict) -> Path:
    return _write(tmp, "registry.json", json.dumps({"lambdas": mapping}))


def test_critical_missing_fails():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        tpl = _write(tmp, "t.yaml", SYNTH_TEMPLATE)
        reg = _registry(tmp, {"fn-a": ["PRESENT", "NEEDED"], "fn-b": ["PRESENT"]})
        result = gate.run_gate(tpl, {}, reg, {"waivers": {}})
        assert result["failed"] is True
        crit = [f for f in result["findings"] if f["classification"] == gate.CRITICAL]
        assert len(crit) == 1
        assert crit[0]["function"] == "fn-a" and crit[0]["var"] == "NEEDED"
        assert "02-compute.yaml" in crit[0]["remediation"]


def test_waiver_suppresses_but_records():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        tpl = _write(tmp, "t.yaml", SYNTH_TEMPLATE)
        reg = _registry(tmp, {"fn-a": ["PRESENT", "NEEDED"]})
        cfg = {
            "waivers": {("fn-a", "NEEDED"): {"reason": "intentional", "owner": "io", "review_by": "2026-12-31"}},
        }
        result = gate.run_gate(tpl, {}, reg, cfg)
        assert result["failed"] is False  # waived -> no critical
        waived = [f for f in result["findings"] if f["classification"] == gate.WAIVED]
        assert len(waived) == 1  # still RECORDED (not silent)
        assert waived[0]["waiver"]["reason"] == "intentional"


def test_advisory_warns_without_failing():
    # ENC-TSK-H16: advisory is read from the registry per-var classification, not
    # a cfg advisory list. A missing advisory var WARNs; the gate does not fail.
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        tpl = _write(tmp, "t.yaml", SYNTH_TEMPLATE)
        reg = _registry(tmp, {"fn-a": {"PRESENT": "deploy-critical", "OPTIONAL": "advisory"}})
        result = gate.run_gate(tpl, {}, reg, {"waivers": {}})
        assert result["failed"] is False
        adv = [f for f in result["findings"] if f["classification"] == gate.ADVISORY]
        assert len(adv) == 1 and adv[0]["var"] == "OPTIONAL"


def test_mixed_entry_critical_fails_advisory_warns():
    # ENC-TSK-H16: in one dict entry, a missing deploy-critical var FAILS while a
    # missing advisory var only WARNs — both surfaced, single registry source.
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        tpl = _write(tmp, "t.yaml", SYNTH_TEMPLATE)
        reg = _registry(
            tmp,
            {"fn-a": {"PRESENT": "deploy-critical", "NEEDED": "deploy-critical", "OPTIONAL": "advisory"}},
        )
        result = gate.run_gate(tpl, {}, reg, {"waivers": {}})
        assert result["failed"] is True
        assert result["counts"][gate.CRITICAL] == 1
        assert result["counts"][gate.ADVISORY] == 1
        crit = [f for f in result["findings"] if f["classification"] == gate.CRITICAL]
        assert crit[0]["var"] == "NEEDED"


def test_all_present_passes():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        tpl = _write(tmp, "t.yaml", SYNTH_TEMPLATE)
        reg = _registry(tmp, {"fn-a": ["PRESENT"], "fn-b": ["PRESENT", "ALSO"]})
        result = gate.run_gate(tpl, {}, reg, {"waivers": {}})
        assert result["failed"] is False
        assert result["findings"] == []


def test_untracked_function_not_gated():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        tpl = _write(tmp, "t.yaml", SYNTH_TEMPLATE)
        # fn-b not in registry -> not gated even though it has extra var.
        reg = _registry(tmp, {"fn-a": ["PRESENT"]})
        result = gate.run_gate(tpl, {}, reg, {"waivers": {}})
        assert all(f["function"] != "fn-b" for f in result["findings"])


def test_load_waivers_filters_example_entries():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        wf = _write(
            tmp,
            "w.json",
            json.dumps(
                {
                    "waivers": [
                        {"function": "EXAMPLE-x", "var": "Y", "reason": "doc"},
                        {"function": "fn-a", "var": "NEEDED", "reason": "real", "owner": "io"},
                    ],
                    # ENC-TSK-H16: advisory_vars is no longer read from this file
                    # (classification lives in the registry). A stale key here must
                    # be ignored, not crash the loader.
                    "advisory_vars": {"_comment": "x", "fn-a": ["OPT"]},
                }
            ),
        )
        cfg = gate.load_waivers(wf)
        assert ("fn-a", "NEEDED") in cfg["waivers"]
        assert ("EXAMPLE-x", "Y") not in cfg["waivers"]
        assert "advisory" not in cfg  # classification no longer sourced here


def test_main_exit_code_nonzero_on_critical():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        tpl = _write(tmp, "t.yaml", SYNTH_TEMPLATE)
        reg = _registry(tmp, {"fn-a": ["PRESENT", "NEEDED"]})
        wf = _write(tmp, "w.json", json.dumps({"waivers": [], "advisory_vars": {}}))
        rc = gate.main(["--template", str(tpl), "--registry", str(reg), "--waivers", str(wf), "--format", "json"])
        assert rc == 2


GRAPH_ENGINE_GAMMA = ("devops-graph-sync-gamma", "devops-graph-query-api-gamma", "enceladus-neo4j-backup-gamma", "enceladus-prod-health-monitor-gamma",
                      "enceladus-graph-health-metrics-gamma")


def _real_gate(stage: str):
    """The shipped registry and the real 02-compute.yaml, rendered for gamma at the given graph engine stage (ENC-TSK-T84-0J criterion 2)."""
    overrides = {"EnvironmentSuffix": "-gamma", "Environment": "gamma", "GraphEngineStage": stage}
    return gate.run_gate(gate.resolver._DEFAULT_TEMPLATE, overrides, gate.resolver._DEFAULT_REGISTRY, gate.load_waivers(gate._DEFAULT_WAIVERS))


def test_graph_engine_is_advisory_on_the_gamma_names_and_never_deploy_critical():
    reg = json.loads(Path(gate.resolver._DEFAULT_REGISTRY).read_text())["lambdas"]
    for fn in GRAPH_ENGINE_GAMMA:
        assert reg[fn]["GRAPH_ENGINE"] == "advisory", fn
    assert not [fn for fn, spec in reg.items() if isinstance(spec, dict) and spec.get("GRAPH_ENGINE") and not fn.endswith("-gamma")], "no production name carries it"
    assert all(spec.get("GRAPH_ENGINE") != "deploy-critical" for spec in reg.values() if isinstance(spec, dict))


def test_at_stage_neo4j_graph_engine_only_warns_and_the_gate_passes():
    result = _real_gate("neo4j")
    assert result["failed"] is False
    ge = sorted(f["function"] for f in result["findings"] if f["var"] == "GRAPH_ENGINE")
    assert ge == sorted(GRAPH_ENGINE_GAMMA)
    assert all(f["classification"] == gate.ADVISORY for f in result["findings"] if f["var"] == "GRAPH_ENGINE")
    # nothing else switched on: the only other finding is the one that was there before (GDS_STANDING_PROJECTION_PREFIX on the gamma query API)
    assert {(f["function"], f["var"]) for f in result["findings"] if f["var"] != "GRAPH_ENGINE"} == {("devops-graph-query-api-gamma", "GDS_STANDING_PROJECTION_PREFIX")}


def test_at_stage_falkordb_graph_engine_is_set_and_gives_no_finding():
    result = _real_gate("falkordb")
    assert result["failed"] is False
    assert not [f for f in result["findings"] if f["var"] == "GRAPH_ENGINE"]


def test_shipped_waiver_file_has_no_active_waivers():
    """The committed waiver file must not pre-waive real findings (stays honest)."""
    cfg = gate.load_waivers(gate._DEFAULT_WAIVERS)
    assert cfg["waivers"] == {}, "shipped waivers file should have zero active waivers"


def _run_all() -> int:
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failures = 0
    for t in tests:
        try:
            t()
            print(f"  PASS {t.__name__}")
        except Exception as exc:  # noqa: BLE001
            failures += 1
            print(f"  FAIL {t.__name__}: {exc}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(_run_all())
