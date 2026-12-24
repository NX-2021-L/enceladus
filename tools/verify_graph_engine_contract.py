#!/usr/bin/env python3
"""Graph engine contract gate (ENC-TSK-T84-0T, ENC-PLN-111; DOC-3E8A49AA7305 section 3).

Production stays on Neo4j until FalkorDB is proven on gamma, and promotes to production continue meanwhile, so
everything for the engine swap that lands on v4/main must be a proven no-op on production. The contract:

  infrastructure/lambda_workflow_manifest.json  ->  expected_graph_engine: {"gamma": <stage>, "prod": "neo4j"}

is the arbiter. Whatever it says is what a plane must read. This gate renders the compute template for each plane
(offline, credential-free) and, with --live, reads the live functions, then compares what the plane ACTUALLY carries
with what the manifest says it must carry. The pattern is tools/verify_lambda_arch_parity.py and
tools/verify_layer_arch_coherence.py (same renderer, same plane parameters).

What counts as an engine signal on a function:
  * an environment variable GRAPH_ENGINE (its value is the engine/stage that function runs),
  * an attachment of the io-kit-graph layer (the FalkorDB client),
  * any environment variable whose name starts with FALKORDB_ (connection variables).
A function with none of these is on Neo4j: that is how every function runs today, so "neo4j" is the implicit value.

Rules for one plane, expected = manifest value:
  * expected "neo4j": NO function may carry any signal, and no GRAPH_ENGINE may hold another value.
  * expected anything else: every GRAPH_ENGINE found must equal it, and at least one function must carry a signal
    (a manifest that promises a stage the template does not render is a disagreement, not a pass).
A disagreement is a FAIL. Exit 0 = every plane agrees, 1 = a plane disagrees, 2 = the gate could not run.

The negative control (--negative-control) injects a synthetic engine signal into a copy of the rendered production
plane and requires the gate to FAIL on it; if it does not, the gate is blind and exits 1. CI runs it every time.
"""

from __future__ import annotations

import argparse
import copy
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = REPO_ROOT / "tools"
MANIFEST_PATH = REPO_ROOT / "infrastructure" / "lambda_workflow_manifest.json"
COMPUTE_TEMPLATE = REPO_ROOT / "infrastructure" / "cloudformation" / "02-compute.yaml"
GAMMA_ENV_FILE = REPO_ROOT / "envs" / "gamma.yaml"

sys.path.insert(0, str(TOOLS_DIR))

PLANES = {
    "prod": {"EnvironmentSuffix": "", "Environment": "production"},
    "gamma": {"EnvironmentSuffix": "-gamma", "Environment": "gamma"},
}
GRAPH_LAYER_MARKER = "io-kit-graph"
ENGINE_VAR = "GRAPH_ENGINE"
DUAL_WRITE_VAR = "GRAPH_DUAL_WRITE_GRAPH"  # ENC-TSK-T84-1G: guarded like the engine variable, on three callers only
# ENC-TSK-T85-0J: the backup function reads the FalkorDB graph by the same key (the export), under the same stage condition.
DUAL_WRITE_CALLERS = frozenset({"GraphSyncFunction", "GraphHealthMetricsFunction", "Neo4jBackupFunction"})
CONNECTION_PREFIX = "FALKORDB_"
IMPLICIT_ENGINE = "neo4j"
# Functions that open the graph through open_repository and read GRAPH_ENGINE (ENC-TSK-T84-0U): the engine sites exist on
# exactly these resources in 02-compute.yaml. coordination_api invokes graph_query_api and opens no graph.
GRAPH_CALLERS = frozenset(
    {"GraphSyncFunction", "GraphQueryApiFunction", "ProdHealthMonitorFunction", "GraphHealthMetricsFunction", "Neo4jBackupFunction"}
)
# ENC-TSK-T85-0T: the graph callers that carry the engine stage and NO dual-write sink, pinned by name in two sets, so a function that gets
# the stage and no sink is a failed test or a changed line here, never only a WARNING at graph_repo.py line 926 at run time. The two are
# NOT the same case.
#   NO_SINK_NO_WRITES: sends no write to the graph (prod_health_monitor/lambda_function.py:217-220 only opens the repository and calls
#                      verify_connectivity()).
#   NO_SINK_KNOWN_GAP: DOES write and the writes are NOT replayed to the second engine. Owner: ENC-TSK-T85-0K (the reload at the switch).
#                      Sites: graph_query_api/flow_weight_refresh.py:161 the refresh watermark MERGE/SET, :295 the reinforcement SET
#                      r.flow_weight, :359 the decay SET (nightly, rule enceladus-graph-flow-weight-refresh-gamma), and
#                      graph_query_api/lambda_function.py:2109 the projection marker MERGE/SET (idle while the projection prefix is unset).
NO_SINK_NO_WRITES = frozenset({"ProdHealthMonitorFunction"})
NO_SINK_KNOWN_GAP = frozenset({"GraphQueryApiFunction"})
NO_SINK_KNOWN_GAP_OWNER = "ENC-TSK-T85-0K"
NO_SINK_KNOWN_GAP_SITES = (
    "graph_query_api/flow_weight_refresh.py:161", "graph_query_api/flow_weight_refresh.py:295", "graph_query_api/flow_weight_refresh.py:359",
    "graph_query_api/lambda_function.py:2109",
)
NO_SINK_CALLERS = NO_SINK_NO_WRITES | NO_SINK_KNOWN_GAP


def no_sink_line(carriers: "set[str]", dual: "set[str]") -> str:
    """The one line the dual-write evidence carries: every function with the engine stage on and no sink, split by whether it writes."""
    rest = set(carriers) - set(dual)
    line = ("engine stage on, no dual-write sink: writes NOT replayed (known gap, owner " + NO_SINK_KNOWN_GAP_OWNER + "): "
            + ", ".join(sorted(rest & NO_SINK_KNOWN_GAP)) + " [" + ", ".join(NO_SINK_KNOWN_GAP_SITES) + "]"
            + "; no writes: " + ", ".join(sorted(rest & NO_SINK_NO_WRITES)))
    if rest - NO_SINK_CALLERS:
        line += "; UNPINNED: " + ", ".join(sorted(rest - NO_SINK_CALLERS))
    return line


def signals(env: Dict[str, str], layers: List[str]) -> Dict[str, Any]:
    """The engine signals one function carries."""
    layer_hit = [l for l in layers if GRAPH_LAYER_MARKER in str(l)]
    conn = sorted(k for k in env if k.startswith(CONNECTION_PREFIX))
    return {"engine": env.get(ENGINE_VAR), "graph_layer": layer_hit, "connection_vars": conn}


def has_signal(sig: Dict[str, Any]) -> bool:
    return bool(sig["engine"] not in (None, "") or sig["graph_layer"] or sig["connection_vars"])


def evaluate_plane(plane: str, expected: str, functions: Dict[str, Dict[str, Any]]) -> Tuple[List[str], List[str]]:
    """Return (failures, notes) for one plane. functions: name -> {"env": {...}, "layers": [...]}"""
    failures: List[str] = []
    carrying = {}
    for name, fn in sorted(functions.items()):
        sig = signals(fn.get("env") or {}, fn.get("layers") or [])
        if has_signal(sig):
            carrying[name] = sig
    if expected == IMPLICIT_ENGINE:
        for name, sig in carrying.items():
            if sig["engine"] not in (None, "", IMPLICIT_ENGINE) or sig["graph_layer"] or sig["connection_vars"]:
                failures.append(
                    f"{plane}: manifest says '{IMPLICIT_ENGINE}' but {name} carries {json.dumps(sig, sort_keys=True)}"
                )
    else:
        for name, sig in carrying.items():
            if sig["engine"] not in (None, "") and sig["engine"] != expected:
                failures.append(f"{plane}: manifest says '{expected}' but {name} has {ENGINE_VAR}={sig['engine']!r}")
        if not carrying:
            failures.append(f"{plane}: manifest says '{expected}' but no function carries any engine signal")
    notes = [f"{plane}: expected={expected} functions={len(functions)} carrying_signal={len(carrying)}"]
    return failures, notes


def load_expected(manifest_path: Path = MANIFEST_PATH) -> Dict[str, str]:
    manifest = json.loads(manifest_path.read_text())
    exp = manifest.get("expected_graph_engine")
    if not isinstance(exp, dict) or not all(isinstance(exp.get(p), str) and exp.get(p) for p in PLANES):
        raise ValueError("lambda_workflow_manifest.json has no expected_graph_engine with a value for gamma and prod")
    return {p: exp[p] for p in PLANES}


def render_plane(template_path: Path, plane: str) -> Dict[str, Dict[str, Any]]:
    import cfn_env_resolver as R  # reuse the per-plane renderer

    template = R.load_template(template_path)
    ctx = R.ResolveContext(R.build_params(template, dict(PLANES[plane])))
    ctx._raw_conditions = template.get("Conditions", {}) or {}
    ctx.conditions = R.evaluate_conditions(template, ctx)
    out: Dict[str, Dict[str, Any]] = {}
    for logical_id, res in (template.get("Resources") or {}).items():
        if not isinstance(res, dict) or res.get("Type") != "AWS::Lambda::Function":
            continue
        cond = res.get("Condition")
        if cond and not ctx.conditions.get(cond, True):
            continue
        props = res.get("Properties") or {}
        name = R._as_scalar(R.resolve(props.get("FunctionName"), ctx))
        env = R.resolve(props.get("Environment"), ctx)
        variables = {}
        if isinstance(env, dict):
            for k, v in (env.get("Variables") or {}).items():
                variables[k] = R._as_scalar(v)
        layers = R.resolve(props.get("Layers"), ctx) or []
        out[name] = {"env": variables, "layers": [str(l) for l in layers] if isinstance(layers, list) else [str(layers)]}
    return out


def fetch_live(name: str) -> Optional[Dict[str, Any]]:
    """Live function configuration via the AWS CLI, or None when the function does not exist."""
    proc = subprocess.run(
        ["aws", "lambda", "get-function-configuration", "--function-name", name, "--region", "us-west-2", "--output", "json"],
        capture_output=True, text=True, timeout=60,
    )
    if proc.returncode != 0:
        if "ResourceNotFoundException" in proc.stderr:
            return None
        raise RuntimeError(f"lambda get-function-configuration {name}: {proc.stderr.strip()[:200]}")
    cfg = json.loads(proc.stdout)
    return {
        "env": (cfg.get("Environment") or {}).get("Variables") or {},
        "layers": [l.get("Arn", "") for l in cfg.get("Layers") or []],
    }


def live_plane(rendered: Dict[str, Dict[str, Any]], fetch: Callable[[str], Optional[Dict[str, Any]]] = fetch_live):
    live: Dict[str, Dict[str, Any]] = {}
    missing: List[str] = []
    for name in sorted(rendered):
        cfg = fetch(name)
        if cfg is None:
            missing.append(name)
        else:
            live[name] = cfg
    return live, missing


def check_template_shape(template: Dict[str, Any]) -> List[str]:
    """Static rules for how the engine is selected (ENC-TSK-T84-0U; DOC-3E8A49AA7305 section 2). Returns failures.

      * the plane-keyed condition IsFalkorDB exists and is the bare duplicated plane expression (no Parameter, no Condition ref);
      * no Parameter is named IsFalkorDB, and no Parameter value may be a bare engine selector: the only engine Parameter is
        GraphEngineStage, which counts only where FalkorDBStageOn (the plane expression ANDed with it) is true;
      * every GRAPH_ENGINE / FALKORDB_ environment value and every io-kit-graph layer attachment sits under an !If on a
        condition derived from the plane (FalkorDBStageOn or IsFalkorDB), never a bare value.
    """
    failures: List[str] = []
    conds = template.get("Conditions") or {}
    params = template.get("Parameters") or {}
    plane_expr = {"Fn::Not": [{"Fn::Equals": [{"Ref": "EnvironmentSuffix"}, ""]}]}
    if "IsFalkorDB" in params:
        failures.append("IsFalkorDB must be a Condition, never a Parameter")
    if conds.get("IsFalkorDB") != plane_expr:
        failures.append("Condition IsFalkorDB must be exactly Not(Equals(Ref EnvironmentSuffix, ''))")
    stage = conds.get("FalkorDBStageOn")
    if not (isinstance(stage, dict) and plane_expr in (stage.get("Fn::And") or [])):
        failures.append("Condition FalkorDBStageOn must AND the plane expression with the stage")
    allowed = {"FalkorDBStageOn", "IsFalkorDB"}

    def walk(node: Any, guarded: bool, where: str) -> None:
        if isinstance(node, dict):
            if "Fn::If" in node and isinstance(node["Fn::If"], list) and node["Fn::If"]:
                cond = node["Fn::If"][0]
                g = guarded or cond in allowed
                for sub in node["Fn::If"][1:]:
                    walk(sub, g, where)
                return
            for k, v in node.items():
                if k in (ENGINE_VAR, DUAL_WRITE_VAR) or str(k).startswith(CONNECTION_PREFIX):
                    own = isinstance(v, dict) and isinstance(v.get("Fn::If"), list) and v["Fn::If"][:1] and v["Fn::If"][0] in allowed
                    if not (guarded or own):
                        failures.append(f"{where}: {k} is set outside a plane-keyed condition")
                walk(v, guarded, where)
        elif isinstance(node, list):
            for v in node:
                walk(v, guarded, where)
        elif isinstance(node, str) and GRAPH_LAYER_MARKER in node and not guarded:
            failures.append(f"{where}: the {GRAPH_LAYER_MARKER} layer is attached outside a plane-keyed condition")

    carriers = set()
    for lid, res in (template.get("Resources") or {}).items():
        if isinstance(res, dict):
            res_guarded = res.get("Condition") in allowed
            walk(res.get("Properties"), res_guarded, lid)
            variables = (((res.get("Properties") or {}).get("Environment") or {}).get("Variables") or {})
            if res.get("Type") == "AWS::Lambda::Function" and ENGINE_VAR in variables:
                carriers.add(lid)
    dual = {lid for lid, res in (template.get("Resources") or {}).items() if isinstance(res, dict)
            and DUAL_WRITE_VAR in ((((res.get("Properties") or {}).get("Environment") or {}).get("Variables")) or {})}
    if dual != DUAL_WRITE_CALLERS:
        failures.append(f"{DUAL_WRITE_VAR} sites are on {sorted(dual)} but must be exactly {sorted(DUAL_WRITE_CALLERS)}")
    if carriers - dual != NO_SINK_CALLERS:
        failures.append(f"functions with {ENGINE_VAR} and no {DUAL_WRITE_VAR} are {sorted(carriers - dual)} but the pinned no-sink set is "
                        f"{sorted(NO_SINK_CALLERS)}: change both lists on purpose")
    if NO_SINK_NO_WRITES & NO_SINK_KNOWN_GAP or not NO_SINK_KNOWN_GAP_OWNER.strip() or not NO_SINK_KNOWN_GAP_SITES:
        failures.append("the no-sink sets overlap, or the known gap has no owner or no sites")
    if carriers != GRAPH_CALLERS:
        failures.append(
            f"GRAPH_ENGINE sites are on {sorted(carriers)} but the graph callers are {sorted(GRAPH_CALLERS)}; "
            f"missing={sorted(GRAPH_CALLERS - carriers)} extra={sorted(carriers - GRAPH_CALLERS)}"
        )
    return failures


def check_stage_declaration(env_file: Path, expected: Dict[str, str]) -> List[str]:
    """envs/gamma.yaml graph_engine_stage must equal expected_graph_engine.gamma in the manifest."""
    import re

    m = re.search(r"^graph_engine_stage:\s*[\"']?([A-Za-z0-9-]+)[\"']?\s*(?:#.*)?$", env_file.read_text(), re.M)
    if not m:
        return [f"{env_file.name} declares no graph_engine_stage"]
    if m.group(1) != expected["gamma"]:
        return [f"{env_file.name} graph_engine_stage={m.group(1)!r} but expected_graph_engine.gamma={expected['gamma']!r}"]
    k = re.search(r"^graph_dual_write_graph:\s*[\"']?([A-Za-z][A-Za-z0-9_-]{0,63}|)[\"']?\s*(?:#.*)?$", env_file.read_text(), re.M)
    if not k:
        return [f"{env_file.name} declares no graph_dual_write_graph"]
    if m.group(1) != "neo4j" and not k.group(1):
        return [f"{env_file.name} graph_dual_write_graph is empty at stage {m.group(1)!r}"]
    return []


def negative_control(expected: Dict[str, str], rendered_prod: Dict[str, Dict[str, Any]]) -> List[str]:
    """Poison a copy of the production plane three ways and require the gate to FAIL each time. Returns problems."""
    if expected.get("prod") != IMPLICIT_ENGINE:
        return []  # the control proves the neo4j rule; a non-neo4j production is checked by the stage rule
    problems: List[str] = []
    victims = sorted(rendered_prod)
    if not victims:
        return ["negative control: the production render has no functions to poison"]
    for label, mutate in (
        ("GRAPH_ENGINE=falkordb", lambda f: f["env"].__setitem__(ENGINE_VAR, "falkordb")),
        ("io-kit-graph layer", lambda f: f["layers"].append("arn:aws:lambda:us-west-2:000000000000:layer:io-kit-graph:7")),
        ("FALKORDB_HOST", lambda f: f["env"].__setitem__("FALKORDB_HOST", "x.internal")),
    ):
        poisoned = copy.deepcopy(rendered_prod)
        mutate(poisoned[victims[0]])
        failures, _ = evaluate_plane("prod", IMPLICIT_ENGINE, poisoned)
        if not failures:
            problems.append(f"negative control: the gate did NOT fail a production function carrying {label}")
    return problems


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--plane", action="append", choices=sorted(PLANES), help="plane(s) to check (default: both)")
    ap.add_argument("--template", default=str(COMPUTE_TEMPLATE))
    ap.add_argument("--manifest", default=str(MANIFEST_PATH))
    ap.add_argument("--live", action="store_true", help="also read the live functions (needs AWS credentials)")
    ap.add_argument("--negative-control", action="store_true", help="prove the gate fails on a poisoned production render")
    args = ap.parse_args(argv)
    planes = args.plane or sorted(PLANES)
    try:
        expected = load_expected(Path(args.manifest))
        failures: List[str] = []
        import cfn_env_resolver as _R

        failures += check_template_shape(_R.load_template(Path(args.template)))
        failures += check_stage_declaration(GAMMA_ENV_FILE, expected)
        rendered_prod = None
        for plane in planes:
            rendered = render_plane(Path(args.template), plane)
            if plane == "prod":
                rendered_prod = rendered
            f, notes = evaluate_plane(plane, expected[plane], rendered)
            failures += f
            print(f"[INFO] render {notes[0]}")
            if args.live:
                live, missing = live_plane(rendered)
                f2, notes2 = evaluate_plane(plane, expected[plane], live)
                failures += [x.replace(f"{plane}:", f"{plane} (live):", 1) for x in f2]
                print(f"[INFO] live   {notes2[0]} not_deployed={len(missing)}")
        if args.negative_control:
            if rendered_prod is None:
                rendered_prod = render_plane(Path(args.template), "prod")
            problems = negative_control(expected, rendered_prod)
            failures += problems
            if not problems:
                print("[INFO] negative control: the gate fails a poisoned production render (3 of 3)")
    except Exception as exc:  # noqa: BLE001
        print(f"[ERROR] graph engine contract gate could not run: {exc}", file=sys.stderr)
        return 2
    for f in failures:
        print(f"[FAIL] {f}")
    if failures:
        print(f"[ERROR] graph engine contract FAILED: {len(failures)} disagreement(s)")
        return 1
    print(f"[INFO] {no_sink_line(GRAPH_CALLERS, DUAL_WRITE_CALLERS)}")
    print(f"[SUCCESS] graph engine contract: plane(s) {', '.join(planes)} agree with expected_graph_engine {expected}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
