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
READER_FILE = REPO_ROOT / "infrastructure" / "graph-plane" / "reader-engines.gamma.yaml"  # ENC-TSK-T87-0G: gamma's reader flips

sys.path.insert(0, str(TOOLS_DIR))

PLANES = {
    "prod": {"EnvironmentSuffix": "", "Environment": "production"},
    "gamma": {"EnvironmentSuffix": "-gamma", "Environment": "gamma"},
}
GRAPH_LAYER_MARKER = "io-kit-graph"
ENGINE_VAR = "GRAPH_ENGINE"
DUAL_WRITE_VAR = "GRAPH_DUAL_WRITE_GRAPH"  # ENC-TSK-T84-1G: guarded like the engine variable, on three callers only
# ENC-TSK-T85-0J: the backup function reads the FalkorDB graph by the same key (the export), under the same stage condition.
# ENC-TSK-T85-0K: graph_query_api joins them: its flow-weight writes are repeat-safe and replayed, so it carries the key (and the wait) at the stage.
DUAL_WRITE_CALLERS = frozenset({"GraphSyncFunction", "GraphHealthMetricsFunction", "Neo4jBackupFunction", "GraphQueryApiFunction"})
# ENC-TSK-T87-0G: the reader that carries the graph key ONLY under its own flip (a caller with the function name AND the key becomes a
# dual-writer at stage dual-write). ENC-TSK-T85-0K: graph_query_api left this set (its writes are replayed now); prod_health_monitor writes nothing.
DUAL_WRITE_FLIP_CALLERS = frozenset({"ProdHealthMonitorFunction"})
# ENC-TSK-T85-0K: the time budget of the replay on a caller that writes through the sink only in a refresh cycle (one statement per edge type).
DUAL_WRITE_WAIT_VAR = "GRAPH_DUAL_WRITE_WAIT_S"
DUAL_WRITE_WAIT_CALLERS = frozenset({"GraphQueryApiFunction"})
# The four readers that can flip alone: reader-file key -> (resource, parameter, condition, function name base). graph_sync has none.
READERS = {
    "graph_query_api": ("GraphQueryApiFunction", "GraphQueryApiReadEngine", "ReadFlipGraphQueryApi", "devops-graph-query-api"),
    "graph_health_metrics": ("GraphHealthMetricsFunction", "GraphHealthMetricsReadEngine", "ReadFlipGraphHealthMetrics", "enceladus-graph-health-metrics"),
    "prod_health_monitor": ("ProdHealthMonitorFunction", "ProdHealthMonitorReadEngine", "ReadFlipProdHealthMonitor", "enceladus-prod-health-monitor"),
    "neo4j_backup": ("Neo4jBackupFunction", "Neo4jBackupReadEngine", "ReadFlipNeo4jBackup", "enceladus-neo4j-backup"),
}
READER_VALUES = ("", "falkordb")


def reader_function_name(key: str, plane: str = "gamma") -> str:
    return READERS[key][3] + PLANES[plane]["EnvironmentSuffix"]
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
NO_SINK_KNOWN_GAP = frozenset()  # ENC-TSK-T85-0K closed the gap on graph_query_api (stamped, replayed flow-weight writes)
NO_SINK_KNOWN_GAP_OWNER = "ENC-TSK-T85-0K"
NO_SINK_KNOWN_GAP_SITES = (
    "graph_query_api/flow_weight_refresh.py:161", "graph_query_api/flow_weight_refresh.py:295", "graph_query_api/flow_weight_refresh.py:359",
    "graph_query_api/lambda_function.py:2109",
)
NO_SINK_CALLERS = NO_SINK_NO_WRITES | NO_SINK_KNOWN_GAP


def no_sink_line(carriers: "set[str]", dual: "set[str]") -> str:
    """The one line the dual-write evidence carries: every function with the engine stage on and no sink, split by whether it writes."""
    rest = set(carriers) - set(dual)
    gap = rest & NO_SINK_KNOWN_GAP
    line = "engine stage on, no dual-write sink: "
    if gap:
        line += ("writes NOT replayed (known gap, owner " + NO_SINK_KNOWN_GAP_OWNER + "): "
                 + ", ".join(sorted(gap)) + " [" + ", ".join(NO_SINK_KNOWN_GAP_SITES) + "]; ")
    line += "no writes: " + ", ".join(sorted(rest & NO_SINK_NO_WRITES))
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


def evaluate_plane(plane: str, expected: str, functions: Dict[str, Dict[str, Any]], flips: frozenset = frozenset()) -> Tuple[List[str], List[str]]:
    """Return (failures, notes) for one plane. functions: name -> {"env": {...}, "layers": [...]}. flips: the function names the reader file
    sets to falkordb (gamma only; empty for production)."""
    failures: List[str] = []
    if flips and expected == IMPLICIT_ENGINE:
        failures.append(f"{plane}: a reader is flipped ({', '.join(sorted(flips))}) while the plane stage is '{IMPLICIT_ENGINE}': a flip needs the stage dual-write or falkordb")
    reader_names = {reader_function_name(k) for k in READERS}
    for f in flips:
        if f not in reader_names:
            failures.append(f"{plane}: {f} is not a reader that can flip")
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
        flip_key_names = {reader_function_name(k) for k, v in READERS.items() if v[0] in DUAL_WRITE_FLIP_CALLERS}
        for name, sig in carrying.items():
            want = "falkordb" if name in flips else expected
            if sig["engine"] not in (None, "") and sig["engine"] != want:
                what = "its reader flip says" if name in flips else "manifest says"
                failures.append(f"{plane}: {what} '{want}' but {name} has {ENGINE_VAR}={sig['engine']!r}")
            env = (functions.get(name) or {}).get("env") or {}
            if name in flips and (DUAL_WRITE_VAR not in env or "FALKORDB_FUNCTION_NAME" not in env):
                failures.append(f"{plane}: {name} is flipped but does not carry both {DUAL_WRITE_VAR} and FALKORDB_FUNCTION_NAME")
            if name in flip_key_names and name not in flips and DUAL_WRITE_VAR in env:
                failures.append(f"{plane}: {name} carries {DUAL_WRITE_VAR} without its flip (a caller with the function and the key is a dual-writer)")
        for f in flips:
            if f in functions and f not in carrying:
                failures.append(f"{plane}: {f} is flipped but carries no engine signal")
        if not carrying:
            failures.append(f"{plane}: manifest says '{expected}' but no function carries any engine signal")
    notes = [f"{plane}: expected={expected} functions={len(functions)} carrying_signal={len(carrying)}"]
    return failures, notes


STAGE_ORDER = ("neo4j", "dual-write", "falkordb")
# ENC-TSK-V42-0A: the one condition that opens the production plane to the engine. It compares two literals.
PRODUCTION_SWITCH = "ProductionGraphEngineOpen"


def production_switch(template: Dict[str, Any]) -> Optional[bool]:
    """True = open, False = closed, None = not the expected shape (Equals of two literal strings)."""
    expr = (template.get("Conditions") or {}).get(PRODUCTION_SWITCH)
    args = expr.get("Fn::Equals") if isinstance(expr, dict) and len(expr) == 1 else None
    if not (isinstance(args, list) and len(args) == 2 and all(isinstance(a, str) for a in args)):
        return None
    return args[0] == args[1]


def check_production_switch(template: Dict[str, Any], expected: Dict[str, str]) -> List[str]:
    """The switch and the manifest change in the same commit (DOC-3E8A49AA7305 section 3): open exactly when production is declared
    at a stage other than neo4j."""
    is_open = production_switch(template)
    if is_open is None:
        return []  # check_template_shape reports the shape
    if is_open == (expected["prod"] != IMPLICIT_ENGINE):
        return []
    return [f"Condition {PRODUCTION_SWITCH} is {'open' if is_open else 'closed'} but expected_graph_engine.prod={expected['prod']!r}: "
            "change both in one commit"]


def live_stage_of(fn: Dict[str, Any]) -> Optional[str]:
    """The stage one LIVE function runs at: GRAPH_ENGINE's value; none of the signals = neo4j (the implicit stage). A layer or a connection
    variable WITHOUT GRAPH_ENGINE, or a value outside the three stages, is None (unknown, never guessed)."""
    sig = signals(fn.get("env") or {}, fn.get("layers") or [])
    if sig["engine"] in (None, ""):
        return IMPLICIT_ENGINE if not (sig["graph_layer"] or sig["connection_vars"]) else None
    return sig["engine"] if sig["engine"] in STAGE_ORDER else None


def caller_function_names(template_path: Path, env_file: Optional[Path] = None, reader_file: Optional[Path] = None) -> List[str]:
    """The function NAMES of the graph callers: the functions that carry the signal when gamma is rendered at dual-write. Exactly
    len(GRAPH_CALLERS) of them, or the template no longer matches the pinned set and the gate cannot decide (an error)."""
    import cfn_env_resolver as R

    template = R.load_template(template_path)
    params = plane_parameters("gamma", env_file, READER_FILE if reader_file is None else reader_file)
    params["GraphEngineStage"], params["GraphDualWriteGraph"] = "dual-write", "probe"
    ctx = R.ResolveContext(R.build_params(template, params))
    ctx._raw_conditions = template.get("Conditions", {}) or {}
    ctx.conditions = R.evaluate_conditions(template, ctx)
    names = []
    for _lid, res in (template.get("Resources") or {}).items():
        if not isinstance(res, dict) or res.get("Type") != "AWS::Lambda::Function":
            continue
        cond = res.get("Condition")
        if cond and not ctx.conditions.get(cond, True):
            continue
        props = res.get("Properties") or {}
        env = R.resolve(props.get("Environment"), ctx)
        variables = {k: R._as_scalar(v) for k, v in ((env or {}).get("Variables") or {}).items()} if isinstance(env, dict) else {}
        layers = R.resolve(props.get("Layers"), ctx) or []
        if has_signal(signals(variables, [str(x) for x in (layers if isinstance(layers, list) else [layers])])):
            names.append(R._as_scalar(R.resolve(props.get("FunctionName"), ctx)))
    if len(names) != len(GRAPH_CALLERS):
        raise ValueError(f"{len(names)} functions carry the signal at dual-write, the pinned set has {len(GRAPH_CALLERS)}")
    return sorted(names)


def evaluate_gamma_transition(declared: str, callers: List[str], live: Dict[str, Dict[str, Any]], missing: List[str],
                              flips: frozenset = frozenset()) -> Tuple[List[str], str]:
    """PRE-DEPLOY, live GAMMA only (the compute plan job runs before the change set, so the live plane may be one step from the declared
    state). Rules (ENC-TSK-T87-0G, the lead's):
      1. graph_sync alone gives the plane's live stage; it is judged against the declared stage: the same, or one step.
      2. Each of the four readers is judged by itself. Live allowed: the plane's live stage, or falkordb WITH both settings (a flipped
         reader, whether the reader file still names it or not). Anything else fails (a reader at neo4j while graph_sync is at dual-write).
      3. One deploy moves EITHER the plane's stage OR at most ONE reader (a flip or a flip back), never both and never two readers. More fails
         with a line that names them. A reader that follows the plane's own move is not a reader move.
      4. The TRANSITION line names the reader that moves and its direction.
    A signal on any other function fails, as does a caller that cannot be read. The strict --live mode after the apply stays exact."""
    failures: List[str] = []
    if declared not in STAGE_ORDER:
        return [f"gamma (live): the declared stage {declared!r} is not one of {', '.join(STAGE_ORDER)}"], f"TRANSITION gamma live=? declared={declared}"
    readers = {reader_function_name(k): k for k in READERS}
    writer = [n for n in callers if n not in readers]
    stages: Dict[str, Optional[str]] = {}
    for name in callers:
        if name in missing or name not in live:
            failures.append(f"gamma (live): graph caller {name} cannot be read (not deployed), so the transition cannot be proven")
            continue
        stages[name] = live_stage_of(live[name])
    for n in sorted(n for n, st in stages.items() if st is None):
        failures.append(f"gamma (live): {n} carries an engine signal that is not a stage ({json.dumps(signals(live[n].get('env') or {}, live[n].get('layers') or []), sort_keys=True)})")
    # 1. the writer gives the plane's live stage
    ls: Optional[str] = None
    if len(writer) == 1 and stages.get(writer[0]) is not None:
        ls = stages[writer[0]]
        if abs(STAGE_ORDER.index(ls) - STAGE_ORDER.index(declared)) > 1:
            failures.append(f"gamma (live): graph_sync is at {ls!r} and the declared stage is {declared!r}: a jump over a stage is never a transition")
    elif len(writer) != 1:
        failures.append(f"gamma (live): expected exactly one writer among the graph callers, found {sorted(writer)}")
    stage_moves = ls is not None and ls != declared
    # 2. each reader by itself
    moves: List[Tuple[str, str]] = []
    if ls is not None:
        for name in sorted(n for n in callers if n in readers and stages.get(n) is not None):
            st = stages[name]
            env = (live.get(name) or {}).get("env") or {}
            flipped_live = st == "falkordb" and ls != "falkordb"
            if st != ls and not (st == "falkordb" and DUAL_WRITE_VAR in env and "FALKORDB_FUNCTION_NAME" in env):
                failures.append(f"gamma (live): reader {name} is at {st!r} while graph_sync is at {ls!r}"
                                + (" and a reader at falkordb needs both settings" if st == "falkordb" else ""))
                continue
            target = "falkordb" if name in flips else declared
            follows_plane = stage_moves and st == ls and target == declared
            if st != target and not follows_plane:
                moves.append((name, "flip" if target == "falkordb" else "flip back"))
    # 3. one deploy: the stage or at most one reader
    if stage_moves and moves:
        failures.append("gamma (live): this deploy moves the plane stage " + f"{ls}->{declared}" + " and also the reader(s) "
                        + ", ".join(f"{n} ({d})" for n, d in moves) + ": one deploy moves the stage OR one reader, never both")
    elif len(moves) > 1:
        failures.append("gamma (live): this deploy moves more than one reader: " + ", ".join(f"{n} ({d})" for n, d in moves) + ": one reader per deploy")
    for name, fn in sorted(live.items()):
        if name not in callers and has_signal(signals(fn.get("env") or {}, fn.get("layers") or [])):
            failures.append(f"gamma (live): {name} is not a graph caller but carries {json.dumps(signals(fn.get('env') or {}, fn.get('layers') or []), sort_keys=True)}")
    # 4. the line
    what = ("stage " + f"{ls}->{declared}") if stage_moves else ("reader " + "; ".join(f"{n} {d}" for n, d in moves) if moves else "no move")
    return failures, f"TRANSITION gamma live={ls if ls else 'unknown'} declared={declared} move: {what}"


def evaluate_live_plane(plane: str, expected: Dict[str, str], live: Dict[str, Dict[str, Any]], missing: List[str], pre_deploy: bool,
                        template_path: Path = COMPUTE_TEMPLATE, env_file: Optional[Path] = None,
                        flips: frozenset = frozenset()) -> Tuple[List[str], str]:
    """The ONE place that judges a live plane. Production is judged by evaluate_plane in EVERY mode (--pre-deploy changes nothing for
    it); gamma is judged by evaluate_plane too unless --pre-deploy, which allows the one-stage transition."""
    if pre_deploy and plane == "gamma":
        return evaluate_gamma_transition(expected["gamma"], caller_function_names(template_path, env_file), live, missing, flips)
    f, notes = evaluate_plane(plane, expected[plane], live, flips)
    return [x.replace(f"{plane}:", f"{plane} (live):", 1) for x in f], f"live   {notes[0]} not_deployed={len(missing)}"


def load_expected(manifest_path: Path = MANIFEST_PATH) -> Dict[str, str]:
    manifest = json.loads(manifest_path.read_text())
    exp = manifest.get("expected_graph_engine")
    if not isinstance(exp, dict) or not all(isinstance(exp.get(p), str) and exp.get(p) for p in PLANES):
        raise ValueError("lambda_workflow_manifest.json has no expected_graph_engine with a value for gamma and prod")
    return {p: exp[p] for p in PLANES}


def read_gamma_declaration(env_file: Path) -> Tuple[str, str]:
    """(graph_engine_stage, graph_dual_write_graph) exactly as the compute workflow reads them from envs/gamma.yaml. An unreadable
    file, a missing line or a stage the workflow would refuse is an error, NEVER a default: a default would render the plane at
    neo4j and let a manifest that says dual-write look consistent (or the reverse)."""
    import re

    try:
        text = Path(env_file).read_text()
    except OSError as exc:
        raise ValueError(f"cannot read {env_file}: {exc}") from exc
    m = re.search(r"^graph_engine_stage:\s*[\"']?([A-Za-z0-9-]+)[\"']?\s*(?:#.*)?$", text, re.M)
    if not m:
        raise ValueError(f"{Path(env_file).name} declares no readable graph_engine_stage")
    k = re.search(r"^graph_dual_write_graph:\s*[\"']?([A-Za-z][A-Za-z0-9_-]{0,63}|)[\"']?\s*(?:#.*)?$", text, re.M)
    if not k:
        raise ValueError(f"{Path(env_file).name} declares no readable graph_dual_write_graph")
    if m.group(1) not in ("neo4j", "dual-write", "falkordb"):
        raise ValueError(f"{Path(env_file).name} graph_engine_stage {m.group(1)!r} is not neo4j, dual-write or falkordb")
    return m.group(1), k.group(1)


def read_reader_declaration(reader_file: Path) -> Tuple[Dict[str, str], List[str]]:
    """(values, problems) of infrastructure/graph-plane/reader-engines.gamma.yaml exactly as the compute workflow reads it: each of the
    four readers named exactly once, with "" or falkordb. An unreadable file is an error (ValueError); what is wrong INSIDE the file
    (a value other than "" or falkordb, a reader named twice, a reader missing, an unknown reader) is a problem the gate FAILS on."""
    import re

    try:
        text = Path(reader_file).read_text()
    except OSError as exc:
        raise ValueError(f"cannot read {reader_file}: {exc}") from exc
    problems: List[str] = []
    values: Dict[str, str] = {}
    seen: Dict[str, int] = {}
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = re.match(r"^([A-Za-z0-9_]+):\s*[\"']?([A-Za-z0-9-]*)[\"']?\s*(?:#.*)?$", line)
        if not m:
            problems.append(f"{Path(reader_file).name}: cannot read the line {line!r}")
            continue
        key, val = m.group(1), m.group(2)
        seen[key] = seen.get(key, 0) + 1
        if key not in READERS:
            problems.append(f"{Path(reader_file).name}: {key!r} is not a reader that can flip ({', '.join(sorted(READERS))}); graph_sync has none")
        elif val not in READER_VALUES:
            problems.append(f"{Path(reader_file).name}: {key} is {val!r}, not empty or falkordb")
        values[key] = val
    for key in sorted(READERS):
        if seen.get(key, 0) == 0:
            problems.append(f"{Path(reader_file).name}: {key} is not named")
        elif seen[key] > 1:
            problems.append(f"{Path(reader_file).name}: {key} is named {seen[key]} times")
    return {k: values.get(k, "") for k in READERS}, problems


def plane_parameters(plane: str, env_file: Optional[Path] = None, reader_file: Optional[Path] = None) -> Dict[str, str]:
    """The parameters the compute workflow passes for a plane. Gamma carries the stage and the dual-write key read from
    envs/gamma.yaml (GraphEngineStage, GraphDualWriteGraph) and the four reader settings read from reader-engines.gamma.yaml;
    production never reads either file: the workflow passes the four reader settings as "" explicitly there."""
    params = dict(PLANES[plane])
    values = {k: "" for k in READERS}
    if plane == "gamma":
        stage, key = read_gamma_declaration(env_file or GAMMA_ENV_FILE)
        params["GraphEngineStage"] = stage
        params["GraphDualWriteGraph"] = key
        values, problems = read_reader_declaration(reader_file or READER_FILE)
        if problems:
            raise ValueError("; ".join(problems))
    for k, (_res, param, _cond, _base) in READERS.items():
        params[param] = values[k]
    return params


def flipped_functions(plane: str, env_file: Optional[Path] = None, reader_file: Optional[Path] = None) -> frozenset:
    """The function names the reader file flips on this plane (production: none)."""
    if plane != "gamma":
        return frozenset()
    values, _ = read_reader_declaration(reader_file or READER_FILE)
    return frozenset(reader_function_name(k) for k, v in values.items() if v == "falkordb")


def render_plane(template_path: Path, plane: str, env_file: Optional[Path] = None, reader_file: Optional[Path] = None,
                 params_override: Optional[Dict[str, str]] = None) -> Dict[str, Dict[str, Any]]:
    import cfn_env_resolver as R  # reuse the per-plane renderer

    template = R.load_template(template_path)
    plane_params = plane_parameters(plane, env_file, reader_file)
    plane_params.update(params_override or {})
    ctx = R.ResolveContext(R.build_params(template, plane_params))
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

      * the condition IsFalkorDB is exactly: the duplicated plane expression OR the production switch (ENC-TSK-V42-0A), and the
        switch compares two literals (never a Parameter or a Ref);
      * no Parameter is named IsFalkorDB or ProductionGraphEngineOpen, and no Parameter value may be a bare engine selector: the only
        engine Parameter is GraphEngineStage, which counts only where FalkorDBStageOn (IsFalkorDB ANDed with it) is true;
      * every GRAPH_ENGINE / FALKORDB_ environment value and every io-kit-graph layer attachment sits under an !If on a
        condition derived from the plane (FalkorDBStageOn or IsFalkorDB), never a bare value.
    """
    failures: List[str] = []
    conds = template.get("Conditions") or {}
    params = template.get("Parameters") or {}
    plane_expr = {"Fn::Not": [{"Fn::Equals": [{"Ref": "EnvironmentSuffix"}, ""]}]}
    for name in ("IsFalkorDB", PRODUCTION_SWITCH):
        if name in params:
            failures.append(f"{name} must be a Condition, never a Parameter")
    if production_switch(template) is None:
        failures.append(f"Condition {PRODUCTION_SWITCH} must be an Equals of two literal strings")
    engine_plane = {"Condition": "IsFalkorDB"}
    if conds.get("IsFalkorDB") != {"Fn::Or": [plane_expr, {"Condition": PRODUCTION_SWITCH}]}:
        failures.append(f"Condition IsFalkorDB must be exactly Or(Not(Equals(Ref EnvironmentSuffix, '')), Condition {PRODUCTION_SWITCH})")
    stage = conds.get("FalkorDBStageOn")
    stage_on = {"Fn::Not": [{"Fn::Equals": [{"Ref": "GraphEngineStage"}, "neo4j"]}]}
    if stage != {"Fn::And": [engine_plane, stage_on]}:
        failures.append("Condition FalkorDBStageOn must AND IsFalkorDB with the stage")
    allowed = {"FalkorDBStageOn", "IsFalkorDB"} | {v[2] for v in READERS.values()}
    # ENC-TSK-T87-0G: the four reader settings: parameters empty by default with exactly two values, conditions that AND the plane, the
    # stage and the reader's own setting (inline: the env resolver rejects !Condition), and no other parameter that selects an engine.
    stage_expr = {"Fn::Not": [{"Fn::Equals": [{"Ref": "GraphEngineStage"}, "neo4j"]}]}
    for key, (_res, param, cond, _base) in sorted(READERS.items()):
        pd = params.get(param) or {}
        if pd.get("Default") != "" or list(pd.get("AllowedValues") or []) != list(READER_VALUES):
            failures.append(f"Parameter {param} must default to empty and allow exactly {list(READER_VALUES)}")
        want = {"Fn::And": [engine_plane, stage_expr, {"Fn::Equals": [{"Ref": param}, "falkordb"]}]}
        if conds.get(cond) != want:
            failures.append(f"Condition {cond} must AND IsFalkorDB, a stage other than neo4j and {param} = falkordb")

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
    def _vars(res):
        return ((((res.get("Properties") or {}).get("Environment") or {}).get("Variables")) or {})

    def _cond_of(v):
        return v["Fn::If"][0] if isinstance(v, dict) and isinstance(v.get("Fn::If"), list) and v["Fn::If"] else None

    resources = template.get("Resources") or {}
    own_flip = {v[0]: v[2] for v in READERS.values()}   # resource -> its own flip condition
    dual = {lid for lid, res in resources.items() if isinstance(res, dict) and DUAL_WRITE_VAR in _vars(res)}
    dual_stage = {lid for lid in dual if _cond_of(_vars(resources[lid])[DUAL_WRITE_VAR]) == "FalkorDBStageOn"}
    dual_flip = {lid for lid in dual if lid in own_flip and _cond_of(_vars(resources[lid])[DUAL_WRITE_VAR]) == own_flip[lid]}
    if dual_stage != DUAL_WRITE_CALLERS:
        failures.append(f"{DUAL_WRITE_VAR} sites under the stage are on {sorted(dual_stage)} but must be exactly {sorted(DUAL_WRITE_CALLERS)}")
    if dual_flip != DUAL_WRITE_FLIP_CALLERS or dual != (dual_stage | dual_flip):
        failures.append(f"{DUAL_WRITE_VAR} sites under a reader's own flip are on {sorted(dual_flip)} but must be exactly "
                        f"{sorted(DUAL_WRITE_FLIP_CALLERS)} and no other site may carry it (found {sorted(dual - dual_stage - dual_flip)})")
    wait_sites = {lid for lid, res in resources.items() if isinstance(res, dict) and DUAL_WRITE_WAIT_VAR in _vars(res)}
    if wait_sites != {lid for lid in dual_stage if lid in {n for n in DUAL_WRITE_WAIT_CALLERS}} or any(
            _cond_of(_vars(resources[lid])[DUAL_WRITE_WAIT_VAR]) != "FalkorDBStageOn" for lid in wait_sites):
        failures.append(f"{DUAL_WRITE_WAIT_VAR} must be an !If on FalkorDBStageOn on exactly {sorted(DUAL_WRITE_WAIT_CALLERS)}, found {sorted(wait_sites)}")
    for lid, res in resources.items():
        if not (isinstance(res, dict) and res.get("Type") == "AWS::Lambda::Function" and ENGINE_VAR in _vars(res)):
            continue
        outer = _cond_of(_vars(res)[ENGINE_VAR])
        if lid in own_flip:
            if outer != own_flip[lid]:
                failures.append(f"{lid}: {ENGINE_VAR} must be an !If on its own flip condition {own_flip[lid]}, found {outer!r}")
        elif outer != "FalkorDBStageOn":
            failures.append(f"{lid}: {ENGINE_VAR} must be an !If on FalkorDBStageOn only (the writer has no reader flip), found {outer!r}")
    if carriers - dual_stage != NO_SINK_CALLERS:
        failures.append(f"functions with {ENGINE_VAR} and no {DUAL_WRITE_VAR} under the stage are {sorted(carriers - dual_stage)} but the pinned no-sink set is "
                        f"{sorted(NO_SINK_CALLERS)}: change both lists on purpose")
    if NO_SINK_NO_WRITES & NO_SINK_KNOWN_GAP or (NO_SINK_KNOWN_GAP and (not NO_SINK_KNOWN_GAP_OWNER.strip() or not NO_SINK_KNOWN_GAP_SITES)):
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


def check_reader_declaration(reader_file: Path, expected: Dict[str, str]) -> List[str]:
    """reader-engines.gamma.yaml: every reader named once with "" or falkordb, and no flip while the gamma stage is neo4j."""
    values, problems = read_reader_declaration(reader_file)
    failures = list(problems)
    flipped = sorted(k for k, v in values.items() if v == "falkordb")
    if flipped and expected["gamma"] == IMPLICIT_ENGINE:
        failures.append(f"{Path(reader_file).name} flips {', '.join(flipped)} while expected_graph_engine.gamma is '{IMPLICIT_ENGINE}'")
    return failures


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
    # ENC-TSK-T87-0G: a reader flip on production, and a flip while gamma is at stage neo4j, must each fail
    poisoned = copy.deepcopy(rendered_prod)
    for k, v in {ENGINE_VAR: "falkordb", DUAL_WRITE_VAR: "x", "FALKORDB_FUNCTION_NAME": "x"}.items():
        poisoned[victims[0]]["env"][k] = v
    if not evaluate_plane("prod", IMPLICIT_ENGINE, poisoned)[0]:
        problems.append("negative control: the gate did NOT fail a flipped reader on production")
    if not evaluate_plane("gamma", IMPLICIT_ENGINE, {}, frozenset({reader_function_name("graph_query_api")}))[0]:
        problems.append("negative control: the gate did NOT fail a reader flip while gamma is at stage neo4j")
    return problems


def negative_control_live(expected: Dict[str, str], rendered_prod: Dict[str, Dict[str, Any]]) -> List[str]:
    """The same three poisons on a LIVE production plane, judged the way main() judges it under --pre-deploy (the mode that relaxes
    gamma): production must still fail every one of them."""
    if expected.get("prod") != IMPLICIT_ENGINE:
        return []
    problems: List[str] = []
    victims = sorted(rendered_prod)
    if not victims:
        return ["live negative control: the production render has no functions to poison"]
    for label, mutate in (
        ("GRAPH_ENGINE=dual-write", lambda f: f["env"].__setitem__(ENGINE_VAR, "dual-write")),
        ("io-kit-graph layer", lambda f: f["layers"].append("arn:aws:lambda:us-west-2:000000000000:layer:io-kit-graph:7")),
        ("FALKORDB_HOST", lambda f: f["env"].__setitem__("FALKORDB_HOST", "x.internal")),
    ):
        poisoned = copy.deepcopy(rendered_prod)
        mutate(poisoned[victims[0]])
        failures, _ = evaluate_live_plane("prod", expected, poisoned, [], True)
        if not failures:
            problems.append(f"live negative control: --pre-deploy did NOT fail a LIVE production function carrying {label}")
    return problems


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--plane", action="append", choices=sorted(PLANES), help="plane(s) to check (default: both)")
    ap.add_argument("--template", default=str(COMPUTE_TEMPLATE))
    ap.add_argument("--manifest", default=str(MANIFEST_PATH))
    ap.add_argument("--env-file", default=str(GAMMA_ENV_FILE), help="envs/gamma.yaml (tests pass a copy)")
    ap.add_argument("--reader-file", default=str(READER_FILE), help="reader-engines.gamma.yaml (tests pass a copy)")
    ap.add_argument("--live", action="store_true", help="also read the live functions (needs AWS credentials)")
    ap.add_argument("--pre-deploy", action="store_true",
                    help="PRE-DEPLOY mode (the health gate of the compute plan job): the live GAMMA plane may be one stage away from the declared "
                         "stage (all callers at the declared stage, or all at the stage before or after it). Production stays strict, live and "
                         "rendered, in every mode. Without this flag both planes are strict (the proof after the apply)")
    ap.add_argument("--negative-control", action="store_true", help="prove the gate fails on a poisoned production render")
    args = ap.parse_args(argv)
    planes = args.plane or sorted(PLANES)
    try:
        expected = load_expected(Path(args.manifest))
        failures: List[str] = []
        import cfn_env_resolver as _R

        template = _R.load_template(Path(args.template))
        failures += check_template_shape(template)
        failures += check_production_switch(template, expected)
        failures += check_stage_declaration(Path(args.env_file), expected)
        reader_failures = check_reader_declaration(Path(args.reader_file), expected)
        failures += reader_failures
        rendered_prod = None
        for plane in planes:
            if reader_failures and plane == "gamma":
                continue  # the flips cannot be rendered from a file that is wrong; the failures above say why
            rendered = render_plane(Path(args.template), plane, Path(args.env_file), Path(args.reader_file))
            flips = flipped_functions(plane, Path(args.env_file), Path(args.reader_file))
            if plane == "prod":
                rendered_prod = rendered
            f, notes = evaluate_plane(plane, expected[plane], rendered, flips)
            failures += f
            print(f"[INFO] render {notes[0]}")
            if args.live:
                live, missing = live_plane(rendered)
                f2, line = evaluate_live_plane(plane, expected, live, missing, args.pre_deploy, Path(args.template), Path(args.env_file), flips)
                failures += f2
                print(f"[INFO] {line}")
        if args.negative_control:
            if rendered_prod is None:
                rendered_prod = render_plane(Path(args.template), "prod")
            problems = negative_control(expected, rendered_prod) + negative_control_live(expected, rendered_prod)
            failures += problems
            if not problems:
                print("[INFO] negative control: the gate fails a poisoned production render (3 of 3), a flipped reader on production, a reader flip at stage neo4j, and a poisoned live production plane under --pre-deploy (3 of 3)")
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
