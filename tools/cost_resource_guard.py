#!/usr/bin/env python3
"""ENC-TSK-R31 (C2.7 / BRD FR-34): persistent-cost CI guard.

Diffs the CloudFormation templates under infrastructure/ between a PR's merge
base and its head, and FAILS when the PR ADDS a resource that bills while idle
(a "persistent cost" resource) -- unless the PR carries the `cost-approved`
label (workflow passes --cost-approved). Cost class C1 guard; see agents.md
cost rule-block v1.

A resource counts as ADDED when its logical id is present in the head template
but absent from the SAME file at the merge base (a brand-new template file
adds every resource in it). Moving a resource between template files therefore
reads as an add and needs the label; adopting already-billed live resources via
the import lane is the same cost decision and is cheap to label.

Flagged additions (one finding line each):

  AWS::SecretsManager::Secret          AWS::KMS::Key
  AWS::EC2::NatGateway                 AWS::EC2::Instance
  AWS::EC2::EIP                        AWS::CloudWatch::Alarm
  AWS::DynamoDB::Table
  AWS::EC2::VPCEndpoint                VpcEndpointType: Interface
  AWS::Events::Rule / Scheduler::Schedule   ScheduleExpression faster than daily
  AWS::S3::Bucket                      versioning Enabled, no NoncurrentVersionExpiration
  AWS::Logs::LogGroup                  no RetentionInDays
  AWS::ECR::Repository                 no LifecyclePolicy
  AWS::Lambda::Function                TracingConfig Mode Active when evaluated for
                                       gamma (literal Active, or Fn::If whose gamma
                                       branch is Active)

Non-prod latent-capability gate (DVP-TSK-B89, CG-6 extension; --scan-nonprod):
a separate full-template scan (not a diff). In every template that has a stage
axis (an EnvironmentSuffix / Environment / Stage style parameter) each C3
resource from NONPROD_C3_TYPES must be behind a Condition that evaluates FALSE
for every non-production binding of the stage parameters (other parameters at
their Default). That covers a toggle parameter defaulting to "false" and a
stage comparison such as IsProduction; a resource with no Condition, or whose
Condition is true/unresolvable in non-prod (for example IsGamma), FAILS.
Pattern: declare the capability, do not instantiate it (DOC-323ED181F51D 3.2).
Known live findings live in tools/cost_resource_guard_nonprod_allowlist.json
with a dated reason. The cost-approved label does not bypass this scan.

Metric dimension allow-list (ENC-TSK-T75-0E, E-B4, test T-E5; --scan-metrics): a static scan of Python
source for CloudWatch metric dimensions, found two ways in any non-test .py file that calls put_metric_data
or builds an EMF envelope (CloudWatchMetrics): an EMF ``"Dimensions": [[...]]`` list, and a
``{"Name": <str>, "Value": ...}`` dimension dict. Also AWS::Logs::MetricFilter MetricTransformations
Dimensions in infrastructure/ templates. Each dimension NAME must be in tools/metric_dimension_allowlist.json
``allowed_dimensions``, or the (file, dimension) pair listed under ``exceptions`` with a dated reason. A new
dimension multiplies billed metric series, so adding one is an allow-list edit that needs io's review; the
cost-approved label does not bypass this scan. Limits: dimension names built at run time (variables) are not
seen; non-Python emitters are not scanned.

Usage:
  cost_resource_guard.py --base <sha> --head <sha> [--cost-approved]
  cost_resource_guard.py --scan-metrics [--metrics-allowlist FILE]
  cost_resource_guard.py --scan-nonprod [--scan-root DIR] [--allowlist FILE]
  cost_resource_guard.py --base-file old.yaml --head-file new.yaml
Environment: COST_APPROVED=true is equivalent to --cost-approved.

Exit 0 = no unapproved findings. Exit 1 = findings and no approval.
Exit 2 = the guard could not run (bad usage, git failure, missing PyYAML).
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Iterable, List, Optional, Tuple

try:
    import yaml  # noqa: F401
except ImportError:  # pragma: no cover
    print("::error::PyYAML is required (pip install pyyaml)")
    sys.exit(2)

try:  # reuse the CFN short-form-tag loader (!Ref / !If / !Sub / !GetAtt -> Fn:: dicts)
    from cfn_deploy_role_reach_guard import CfnLoader  # type: ignore
except ImportError:  # imported as tools.cost_resource_guard
    from tools.cfn_deploy_role_reach_guard import CfnLoader  # type: ignore

APPROVAL_LABEL = "cost-approved"
TEMPLATE_ROOT = "infrastructure"
TEMPLATE_SUFFIXES = (".yaml", ".yml", ".json", ".template")

# Condition names whose truth value under a gamma deploy is known.
GAMMA_CONDITIONS = {"IsGamma": True, "IsNotGamma": False}

Finding = Tuple[str, str, str, str]  # (file, logical_id, resource_type, reason)


# --------------------------------------------------------------------------
# Template loading
# --------------------------------------------------------------------------
def load_template_text(text: str) -> dict:
    """Parse CFN YAML (with short-form tags) or JSON; {} when not a template."""
    doc = yaml.load(text, Loader=CfnLoader)  # JSON is a YAML subset
    if not isinstance(doc, dict) or not isinstance(doc.get("Resources"), dict):
        return {}
    return doc


def _resources(template: dict) -> dict:
    res = template.get("Resources") if isinstance(template, dict) else None
    return res if isinstance(res, dict) else {}


# --------------------------------------------------------------------------
# Intrinsic helpers
# --------------------------------------------------------------------------
def _props(resource: Any) -> dict:
    p = resource.get("Properties") if isinstance(resource, dict) else None
    return p if isinstance(p, dict) else {}


def _candidates(value: Any, template: dict, gamma: bool = False) -> List[Any]:
    """Possible concrete values of a property. Ref -> parameter Default;
    Fn::If -> both branches (or the gamma branch when gamma=True and the
    condition is a known gamma switch). Unresolvable -> []."""
    if isinstance(value, dict) and len(value) == 1:
        (key, arg), = value.items()
        if key == "Ref":
            params = template.get("Parameters")
            p = params.get(arg) if isinstance(params, dict) else None
            if isinstance(p, dict) and "Default" in p:
                return [p["Default"]]
            return []
        if key == "Fn::If" and isinstance(arg, list) and len(arg) == 3:
            cond, a, b = arg
            if gamma and cond in GAMMA_CONDITIONS:
                return _candidates(a if GAMMA_CONDITIONS[cond] else b, template, gamma)
            return _candidates(a, template, gamma) + _candidates(b, template, gamma)
        if key == "Fn::Sub" and isinstance(arg, str) and "${" not in arg:
            return [arg]
        return []  # other intrinsics (GetAtt, Join, ...) are not statically resolvable
    if isinstance(value, dict) and value.get("Ref") == "AWS::NoValue":
        return []
    return [value]


def _contains_key(node: Any, names: Iterable[str]) -> bool:
    names = tuple(names)
    if isinstance(node, dict):
        return any(k in names or _contains_key(v, names) for k, v in node.items())
    if isinstance(node, list):
        return any(_contains_key(v, names) for v in node)
    return False


def _truthy_present(value: Any) -> bool:
    """A property counts as set when present and not AWS::NoValue/None."""
    if value is None:
        return False
    if isinstance(value, dict) and value.get("Ref") == "AWS::NoValue":
        return False
    return True


# --------------------------------------------------------------------------
# Schedule parsing
# --------------------------------------------------------------------------
_RATE = re.compile(r"^rate\(\s*(\d+)\s+(minutes?|hours?|days?)\s*\)$", re.I)
_CRON = re.compile(r"^cron\((.*)\)$", re.I)


def _expand(field: str, lo: int, hi: int) -> Optional[set]:
    out: set = set()
    for part in field.split(","):
        step = 1
        if "/" in part:
            part, step_s = part.split("/", 1)
            if not step_s.isdigit() or int(step_s) < 1:
                return None
            step = int(step_s)
        if part == "*":
            start, end = lo, hi
        elif "-" in part:
            a, _, b = part.partition("-")
            if not (a.isdigit() and b.isdigit()):
                return None
            start, end = int(a), int(b)
        elif part.isdigit():
            start = int(part)
            end = hi if step != 1 else start
        else:
            return None
        out.update(range(start, end + 1, step))
    return out


def schedule_faster_than_daily(expr: Any) -> Optional[bool]:
    """True/False for a rate()/cron()/at() expression; None when unparseable."""
    if not isinstance(expr, str):
        return None
    expr = expr.strip()
    if expr.lower().startswith("at("):
        return False
    m = _RATE.match(expr)
    if m:
        n, unit = int(m.group(1)), m.group(2).lower()
        if unit.startswith("minute"):
            return n < 1440
        if unit.startswith("hour"):
            return n < 24
        return False
    m = _CRON.match(expr)
    if m:
        fields = m.group(1).split()
        if len(fields) != 6:
            return None
        mins = _expand(fields[0], 0, 59)
        hours = _expand(fields[1], 0, 23)
        if not mins or not hours:
            return None
        return len(mins) * len(hours) > 1
    return None


# --------------------------------------------------------------------------
# Rules: each returns a reason string (flag) or None
# --------------------------------------------------------------------------
def _rule_always(reason: str):
    return lambda res, tpl: reason


def _rule_vpc_endpoint(res: dict, tpl: dict) -> Optional[str]:
    kinds = _candidates(_props(res).get("VpcEndpointType"), tpl)
    if any(str(k).lower() == "interface" for k in kinds):
        return "Interface VPC endpoint bills hourly per AZ"
    return None


def _rule_schedule(res: dict, tpl: dict) -> Optional[str]:
    expr = _props(res).get("ScheduleExpression")
    if expr is None:
        return None
    verdicts = [schedule_faster_than_daily(c) for c in _candidates(expr, tpl)]
    if any(v for v in verdicts):
        return "ScheduleExpression fires faster than daily"
    return None


def _rule_s3(res: dict, tpl: dict) -> Optional[str]:
    props = _props(res)
    versioning = props.get("VersioningConfiguration")
    statuses = []
    if isinstance(versioning, dict):
        if "Fn::If" in versioning:
            statuses = [c for c in _flatten_if(versioning, "Status")]
        else:
            statuses = _candidates(versioning.get("Status"), tpl)
    if not any(str(s).lower() == "enabled" for s in statuses):
        return None
    lifecycle = props.get("LifecycleConfiguration")
    if _contains_key(lifecycle, ("NoncurrentVersionExpiration", "NoncurrentVersionExpirationInDays")):
        return None
    return "versioned bucket has no NoncurrentVersionExpiration lifecycle rule"


def _flatten_if(node: Any, key: str) -> List[Any]:
    """Collect `key` values across the branches of an Fn::If-wrapped mapping."""
    if isinstance(node, dict):
        if "Fn::If" in node and isinstance(node["Fn::If"], list) and len(node["Fn::If"]) == 3:
            return _flatten_if(node["Fn::If"][1], key) + _flatten_if(node["Fn::If"][2], key)
        v = node.get(key)
        return [v] if v is not None else []
    return []


def _rule_log_group(res: dict, tpl: dict) -> Optional[str]:
    if _truthy_present(_props(res).get("RetentionInDays")):
        return None
    return "log group has no RetentionInDays (retains forever)"


def _rule_ecr(res: dict, tpl: dict) -> Optional[str]:
    if _truthy_present(_props(res).get("LifecyclePolicy")):
        return None
    return "ECR repository has no LifecyclePolicy (images accumulate)"


def _rule_tracing(res: dict, tpl: dict) -> Optional[str]:
    props = _props(res)
    tracing = props.get("TracingConfig")
    modes: List[Any] = []
    if isinstance(tracing, dict):
        modes = _gamma_modes_from_if(tracing, tpl)
    # AWS::Serverless::Function uses Tracing: Active
    modes += _candidates(props.get("Tracing"), tpl, gamma=True)
    if any(str(m).lower() == "active" for m in modes):
        return "TracingConfig Mode Active on a gamma function (use PassThrough on gamma)"
    return None


def _gamma_modes_from_if(node: Any, tpl: dict) -> List[Any]:
    """TracingConfig Mode values as seen by a gamma deploy (known switch -> one
    branch; unknown condition -> either branch, conservatively)."""
    if isinstance(node, dict) and "Fn::If" in node:
        cond, a, b = node["Fn::If"]
        if cond in GAMMA_CONDITIONS:
            return _gamma_modes_from_if(a if GAMMA_CONDITIONS[cond] else b, tpl)
        return _gamma_modes_from_if(a, tpl) + _gamma_modes_from_if(b, tpl)
    if isinstance(node, dict):
        return _candidates(node.get("Mode"), tpl, gamma=True)
    return []


RULES = {
    "AWS::SecretsManager::Secret": _rule_always("Secrets Manager secret bills monthly per secret"),
    "AWS::KMS::Key": _rule_always("KMS key bills monthly per key"),
    "AWS::EC2::NatGateway": _rule_always("NAT gateway bills hourly plus per GB"),
    "AWS::EC2::VPCEndpoint": _rule_vpc_endpoint,
    "AWS::EC2::Instance": _rule_always("EC2 instance bills while running"),
    "AWS::EC2::EIP": _rule_always("Elastic IP bills hourly"),
    "AWS::CloudWatch::Alarm": _rule_always("CloudWatch alarm bills monthly per alarm"),
    "AWS::Events::Rule": _rule_schedule,
    "AWS::Scheduler::Schedule": _rule_schedule,
    "AWS::DynamoDB::Table": _rule_always("DynamoDB table (storage/capacity/PITR bill while idle)"),
    "AWS::S3::Bucket": _rule_s3,
    "AWS::Logs::LogGroup": _rule_log_group,
    "AWS::ECR::Repository": _rule_ecr,
    "AWS::Lambda::Function": _rule_tracing,
    "AWS::Serverless::Function": _rule_tracing,
}


# --------------------------------------------------------------------------
# Diff + evaluation
# --------------------------------------------------------------------------
def evaluate_resource(logical_id: str, resource: Any, template: dict) -> Optional[str]:
    if not isinstance(resource, dict):
        return None
    rule = RULES.get(resource.get("Type"))
    return rule(resource, template) if rule else None


def find_findings(base_tpl: dict, head_tpl: dict, file: str = "<template>") -> List[Finding]:
    """Findings for resources ADDED in head_tpl relative to base_tpl."""
    base_ids = set(_resources(base_tpl))
    out: List[Finding] = []
    for logical_id, resource in _resources(head_tpl).items():
        if logical_id in base_ids:
            continue
        reason = evaluate_resource(logical_id, resource, head_tpl)
        if reason:
            out.append((file, logical_id, str(resource.get("Type")), reason))
    return out


# --------------------------------------------------------------------------
# Non-prod latent-capability gate (DVP-TSK-B89)
# --------------------------------------------------------------------------
# C3 (persistent, monthly-billed) types the gate covers. Deliberately a small
# explicit list: the always-on, big-ticket resources. Neo4j/Aura is not a
# CloudFormation resource and is out of scope. The diff guard above still covers
# the long tail (secrets, KMS, alarms, tables, ...) at add time.
NONPROD_C3_TYPES = {
    "AWS::EC2::NatGateway": None,
    "AWS::EC2::EIP": None,
    "AWS::EC2::VPCEndpoint": _rule_vpc_endpoint,  # Interface endpoints only; Gateway is free
    "AWS::EC2::Instance": None,
    "AWS::RDS::DBInstance": None,
    "AWS::RDS::DBCluster": None,
    "AWS::OpenSearchService::Domain": None,
    "AWS::Elasticsearch::Domain": None,
    "AWS::OpenSearchServerless::Collection": None,
    "AWS::ElastiCache::CacheCluster": None,
    "AWS::ElastiCache::ReplicationGroup": None,
    "AWS::MemoryDB::Cluster": None,
    "AWS::Redshift::Cluster": None,
    "AWS::Lightsail::Instance": None,
    "AWS::Lightsail::Database": None,
}
STAGE_PARAMS = ("EnvironmentSuffix", "Environment", "Stage", "EnvName", "EnvironmentName", "DeployStage")
PROD_VALUES = {"", "production", "prod", "live"}
NONPROD_FALLBACK = {"Suffix": "-gamma"}
NONPROD_ALLOWLIST = "tools/cost_resource_guard_nonprod_allowlist.json"
NONPROD_ROOT = "infrastructure/cloudformation"


def _norm(v: Any) -> Optional[str]:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (str, int, float)):
        return str(v).strip().lower() if str(v).strip().lower() in ("true", "false") else str(v)
    return None


def _cond_value(node: Any, tpl: dict, binding: dict) -> Optional[str]:
    if isinstance(node, dict) and set(node) == {"Ref"}:
        name = node["Ref"]
        if name in binding:
            return _norm(binding[name])
        p = (tpl.get("Parameters") or {}).get(name)
        if isinstance(p, dict) and "Default" in p:
            return _norm(p["Default"])
        return None
    return _norm(node)


def eval_condition(node: Any, tpl: dict, binding: dict, _seen: tuple = ()) -> Optional[bool]:
    """Three-valued CFN condition evaluation (True / False / None=unresolvable)."""
    if isinstance(node, str):  # a named condition
        if node in _seen:
            return None
        body = (tpl.get("Conditions") or {}).get(node)
        return None if body is None else eval_condition(body, tpl, binding, _seen + (node,))
    if not isinstance(node, dict) or len(node) != 1:
        return None
    (key, arg), = node.items()
    if key in ("Condition", "Fn::Condition"):  # `!Condition X` loads as Fn::Condition
        return eval_condition(arg, tpl, binding, _seen)
    if key == "Fn::Equals" and isinstance(arg, list) and len(arg) == 2:
        a, b = _cond_value(arg[0], tpl, binding), _cond_value(arg[1], tpl, binding)
        return None if a is None or b is None else a == b
    if key == "Fn::Not" and isinstance(arg, list) and len(arg) == 1:
        v = eval_condition(arg[0], tpl, binding, _seen)
        return None if v is None else not v
    if key in ("Fn::And", "Fn::Or") and isinstance(arg, list):
        vals = [eval_condition(x, tpl, binding, _seen) for x in arg]
        decisive = False if key == "Fn::And" else True
        if any(v is decisive for v in vals):
            return decisive
        return None if any(v is None for v in vals) else (not decisive)
    return None


def nonprod_bindings(tpl: dict) -> List[dict]:
    """Bindings that put every stage parameter in a non-production value.
    [] when the template has no stage axis (single-stage template: out of scope)."""
    params = tpl.get("Parameters") or {}
    axes = {}
    for name in STAGE_PARAMS:
        p = params.get(name)
        if not isinstance(p, dict):
            continue
        allowed = [str(v) for v in (p.get("AllowedValues") or [])]
        vals = [v for v in allowed if v.strip().lower() not in PROD_VALUES]
        if not vals:
            vals = ["-gamma" if name.endswith("Suffix") else "gamma"]
        axes[name] = vals
    bindings: List[dict] = [{}]
    for name, vals in axes.items():
        bindings = [{**b, name: v} for b in bindings for v in vals]
    return bindings if axes else []


def find_nonprod_ungated(tpl: dict, file: str = "<template>") -> List[Finding]:
    bindings = nonprod_bindings(tpl)
    out: List[Finding] = []
    if not bindings:
        return out
    for logical_id, res in _resources(tpl).items():
        if not isinstance(res, dict) or res.get("Type") not in NONPROD_C3_TYPES:
            continue
        pred = NONPROD_C3_TYPES[res["Type"]]
        if pred is not None and not pred(res, tpl):
            continue  # e.g. Gateway VPC endpoint
        cond = res.get("Condition")
        if cond is None:
            why = "no Condition: instantiated in every non-prod stage"
        else:
            states = [eval_condition(cond, tpl, b) for b in bindings]
            if all(s is False for s in states):
                continue  # gated: declared, not instantiated in non-prod
            why = (f"Condition {cond} is "
                   f"{'unresolvable' if any(s is None for s in states) else 'true'} in a non-prod stage")
        out.append((file, logical_id, str(res["Type"]),
                    f"C3 resource not gated off in non-prod ({why}); gate it behind a stage-scoped "
                    f"Condition defaulting to false (declare, do not instantiate)"))
    return out


def load_allowlist(path: Optional[str]) -> dict:
    import json
    if not path or not Path(path).is_file():
        return {}
    entries = json.loads(Path(path).read_text()).get("entries", [])
    return {(e["file"], e["logical_id"]): e for e in entries}


def scan_nonprod(root: str, repo_root: str = ".", allowlist: Optional[dict] = None) -> Tuple[List[Finding], List[Tuple[Finding, dict]], List[str]]:
    """(failures, allow-listed, warnings) across every template under root."""
    allowlist = allowlist or {}
    failures: List[Finding] = []
    allowed: List[Tuple[Finding, dict]] = []
    warnings: List[str] = []
    base = Path(repo_root)
    hit = set()
    for p in sorted((base / root).rglob("*")):
        if not p.is_file() or not p.name.endswith(TEMPLATE_SUFFIXES):
            continue
        rel = p.relative_to(base).as_posix()
        try:
            tpl = load_template_text(p.read_text())
        except yaml.YAMLError as exc:
            warnings.append(f"{rel}: unparseable ({type(exc).__name__}); skipped")
            continue
        if not tpl:
            continue
        for f in find_nonprod_ungated(tpl, rel):
            entry = allowlist.get((f[0], f[1]))
            if entry:
                hit.add((f[0], f[1]))
                allowed.append((f, entry))
            else:
                failures.append(f)
    for key in sorted(set(allowlist) - hit):
        warnings.append(f"stale allow-list entry {key[0]}:{key[1]} (resource gone or now gated); remove it")
    return failures, allowed, warnings


# ---------------------------------------------------------------------------
# ENC-TSK-T75-0E: metric dimension allow-list scan (T-E5)
# ---------------------------------------------------------------------------
METRICS_ALLOWLIST = "tools/metric_dimension_allowlist.json"
METRICS_PY_ROOTS = ("backend", "tools")
_METRICS_SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "__pycache__", "cutover-safety-net",
                      "cost_resource_guard_fixtures"}

MetricFinding = Tuple[str, int, str]  # (file, line, dimension)


def _is_test_file(path: str) -> bool:
    name = os.path.basename(path)
    return name.startswith("test_") or name.endswith("_test.py") or "/tests/" in path.replace(os.sep, "/")


def metric_dimensions_in_source(src: str, file: str = "<src>") -> List[MetricFinding]:
    """Dimension names declared in one Python source (see the module docstring for the two shapes)."""
    if "put_metric_data" not in src and "CloudWatchMetrics" not in src:
        return []
    try:
        tree = ast.parse(src)
    except (SyntaxError, ValueError):
        return []
    found: List[MetricFinding] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Dict):
            continue
        keys = [k.value if isinstance(k, ast.Constant) else None for k in node.keys]
        if "Dimensions" in keys:
            value = node.values[keys.index("Dimensions")]
            if isinstance(value, (ast.List, ast.Tuple)):
                for elt in value.elts:
                    if isinstance(elt, (ast.List, ast.Tuple)):  # EMF: [["tool"], ["tool", "Mode"]]
                        for inner in elt.elts:
                            if isinstance(inner, ast.Constant) and isinstance(inner.value, str):
                                found.append((file, inner.lineno, inner.value))
        if "Name" in keys and "Value" in keys:
            name = node.values[keys.index("Name")]
            if isinstance(name, ast.Constant) and isinstance(name.value, str):
                found.append((file, name.lineno, name.value))
    return found


def metric_dimensions_in_template(tpl: dict, file: str = "<template>") -> List[MetricFinding]:
    """Dimension names on AWS::Logs::MetricFilter MetricTransformations."""
    found: List[MetricFinding] = []
    for _lid, res in _resources(tpl).items():
        if not isinstance(res, dict) or res.get("Type") != "AWS::Logs::MetricFilter":
            continue
        for mt in _props(res).get("MetricTransformations") or []:
            dims = mt.get("Dimensions") if isinstance(mt, dict) else None
            for d in dims or []:
                key = d.get("Key") if isinstance(d, dict) else None
                if isinstance(key, str):
                    found.append((file, 0, key))
    return found


def load_metrics_allowlist(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    allowed = data.get("allowed_dimensions")
    if not isinstance(allowed, list) or not all(isinstance(x, str) for x in allowed):
        raise ValueError("allowed_dimensions must be a list of strings")
    return data


def collect_metric_dimensions(repo_root: str = ".", py_roots: Iterable[str] = METRICS_PY_ROOTS,
                              template_root: str = NONPROD_ROOT) -> List[MetricFinding]:
    found: List[MetricFinding] = []
    root = Path(repo_root)
    for top in py_roots:
        for dirpath, dirnames, filenames in os.walk(root / top):
            dirnames[:] = [d for d in dirnames if d not in _METRICS_SKIP_DIRS]
            for fname in sorted(filenames):
                full = Path(dirpath) / fname
                rel = str(full.relative_to(root))
                if not fname.endswith(".py") or _is_test_file(rel):
                    continue
                try:
                    src = full.read_text(encoding="utf-8")
                except (OSError, UnicodeDecodeError):
                    continue
                found.extend(metric_dimensions_in_source(src, rel))
    tdir = root / template_root
    if tdir.is_dir():
        for tpath in sorted(tdir.glob("*.yaml")):
            try:
                tpl = load_template_text(tpath.read_text(encoding="utf-8"))
            except (OSError, yaml.YAMLError):
                continue
            found.extend(metric_dimensions_in_template(tpl, str(tpath.relative_to(root))))
    return found


def check_metric_dimensions(found: List[MetricFinding], allow: dict) -> Tuple[List[MetricFinding], List[str]]:
    """(violations, stale-exception warnings). Pure: tested directly."""
    allowed = set(allow.get("allowed_dimensions") or [])
    exceptions = {(e["file"], e["dimension"]): e for e in allow.get("exceptions") or []}
    used = set()
    violations: List[MetricFinding] = []
    for file, line, dim in found:
        if dim in allowed:
            continue
        if (file, dim) in exceptions:
            used.add((file, dim))
            continue
        violations.append((file, line, dim))
    warnings = [f"stale metric-dimension exception {f}:{d} (no longer emitted); remove it"
                for (f, d) in sorted(set(exceptions) - used)]
    return violations, warnings


def run_metrics_scan(violations: List[MetricFinding], warnings: List[str], annotate: bool = False, out=None) -> int:
    out = out or sys.stdout
    for w in warnings:
        print(f"WARN {w}", file=out)
    for file, line, dim in violations:
        msg = (f"metric dimension '{dim}' is not in {METRICS_ALLOWLIST} allowed_dimensions "
               "(each new dimension multiplies billed series; add it there with io's review)")
        if annotate:
            print(f"::error file={file},line={line},title=metric-dimension::{msg}", file=out)
        else:
            print(f"FAIL {file}:{line}: {msg}", file=out)
    if violations:
        print(f"cost-resource-guard --scan-metrics: {len(violations)} dimension(s) outside the allow-list", file=out)
        return 1
    print("cost-resource-guard --scan-metrics: OK, every metric dimension is allow-listed", file=out)
    return 0


def run_scan(failures, allowed, warnings, annotate: bool = False, out=None) -> int:
    out = out or sys.stdout
    for w in warnings:
        print(f"WARN {w}", file=out)
    for f, e in allowed:
        print(f"ALLOWED {f[0]}: {f[1]} ({f[2]}) since {e.get('added', '?')}: {e.get('reason', '')}", file=out)
    for f in failures:
        if annotate:
            print(f"::error file={f[0]},title=cost-resource-guard-nonprod::FAIL {f[1]} ({f[2]}): {f[3]}", file=out)
        else:
            print(f"FAIL {f[0]}: {f[1]} ({f[2]}): {f[3]}", file=out)
    if failures:
        print(f"cost-resource-guard --scan-nonprod: {len(failures)} ungated non-prod C3 resource(s); "
              f"{len(allowed)} allow-listed", file=out)
        return 1
    print(f"cost-resource-guard --scan-nonprod: OK, all non-prod C3 resources gated "
          f"({len(allowed)} allow-listed)", file=out)
    return 0


def _git(args: List[str], cwd: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)


def _git_show(rev: str, path: str, cwd: str) -> Optional[str]:
    proc = _git(["show", f"{rev}:{path}"], cwd)
    return proc.stdout if proc.returncode == 0 else None


def diff_git(base: str, head: str, repo_root: str = ".") -> Tuple[List[Finding], List[str]]:
    """Findings + warnings for templates changed between base and head."""
    mb = _git(["merge-base", base, head], repo_root)
    merge_base = mb.stdout.strip() if mb.returncode == 0 and mb.stdout.strip() else base
    names = _git(["diff", "--name-only", "--diff-filter=ACMR", merge_base, head, "--", TEMPLATE_ROOT], repo_root)
    if names.returncode != 0:
        raise RuntimeError(f"git diff failed: {names.stderr.strip()}")
    findings: List[Finding] = []
    warnings: List[str] = []
    for path in sorted(p for p in names.stdout.splitlines() if p.endswith(TEMPLATE_SUFFIXES)):
        head_text = _git_show(head, path, repo_root)
        if head_text is None:
            continue
        try:
            head_tpl = load_template_text(head_text)
        except yaml.YAMLError as exc:
            warnings.append(f"{path}: head template unparseable ({type(exc).__name__}); skipped")
            continue
        if not head_tpl:
            continue  # not a CloudFormation template (import map, manifest, ...)
        base_text = _git_show(merge_base, path, repo_root)
        try:
            base_tpl = load_template_text(base_text) if base_text else {}
        except yaml.YAMLError:
            base_tpl = {}
        findings.extend(find_findings(base_tpl, head_tpl, path))
    return findings, warnings


def format_finding(f: Finding, annotate: bool = False, approved: bool = False) -> str:
    """One line per finding; GitHub annotation form when annotate=True."""
    file, logical_id, rtype, reason = f
    tag = "APPROVED" if approved else "FAIL"
    body = f"{logical_id} ({rtype}): {reason}"
    if annotate:
        level = "notice" if approved else "error"
        return f"::{level} file={file},title=cost-resource-guard::{tag} {body}"
    return f"{tag} {file}: {body}"


def run(findings: List[Finding], approved: bool, annotate: bool = False, out=None) -> int:
    out = out or sys.stdout
    for f in findings:
        print(format_finding(f, annotate, approved), file=out)
    if not findings:
        print("cost-resource-guard: no persistent-cost resources added", file=out)
        return 0
    if approved:
        print(f"cost-resource-guard: {len(findings)} finding(s) accepted via '{APPROVAL_LABEL}' label", file=out)
        return 0
    print(f"cost-resource-guard: {len(findings)} unapproved persistent-cost addition(s); "
          f"add the '{APPROVAL_LABEL}' label to accept", file=out)
    return 1


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--base", help="PR base commit (merge base is computed)")
    ap.add_argument("--head", help="PR head commit")
    ap.add_argument("--base-file", help="old template file (single-pair mode)")
    ap.add_argument("--head-file", help="new template file (single-pair mode)")
    ap.add_argument("--repo-root", default=".")
    ap.add_argument("--scan-nonprod", action="store_true",
                    help="full scan: C3 resources must be gated off in non-prod stages (DVP-TSK-B89)")
    ap.add_argument("--scan-root", default=NONPROD_ROOT, help="template directory for --scan-nonprod")
    ap.add_argument("--allowlist", default=NONPROD_ALLOWLIST, help="allow-list JSON for --scan-nonprod")
    ap.add_argument("--scan-metrics", action="store_true",
                    help="metric dimension allow-list scan (ENC-TSK-T75-0E, T-E5); the label does not bypass")
    ap.add_argument("--metrics-allowlist", default=METRICS_ALLOWLIST, help="allow-list JSON for --scan-metrics")
    ap.add_argument("--cost-approved", action="store_true",
                    help=f"PR carries the '{APPROVAL_LABEL}' label (also env COST_APPROVED=true)")
    args = ap.parse_args(argv)
    approved = args.cost_approved or os.environ.get("COST_APPROVED", "").strip().lower() == "true"
    annotate = os.environ.get("GITHUB_ACTIONS") == "true"
    if args.scan_metrics:
        try:
            allow = load_metrics_allowlist(str(Path(args.repo_root) / args.metrics_allowlist))
            found = collect_metric_dimensions(args.repo_root)
            violations, warns = check_metric_dimensions(found, allow)
            return run_metrics_scan(violations, warns, annotate=annotate)
        except (OSError, ValueError, KeyError, yaml.YAMLError) as exc:
            print(f"::error::cost-resource-guard --scan-metrics could not run: {exc}")
            return 2
    if args.scan_nonprod:
        try:
            allow = load_allowlist(str(Path(args.repo_root) / args.allowlist))
            return run_scan(*scan_nonprod(args.scan_root, args.repo_root, allow), annotate=annotate)
        except (OSError, ValueError, KeyError, yaml.YAMLError) as exc:
            print(f"::error::cost-resource-guard --scan-nonprod could not run: {exc}")
            return 2
    try:
        if args.head_file:
            base_tpl = load_template_text(Path(args.base_file).read_text()) if args.base_file else {}
            head_tpl = load_template_text(Path(args.head_file).read_text())
            findings, warnings = find_findings(base_tpl, head_tpl, args.head_file), []
        elif args.base and args.head:
            findings, warnings = diff_git(args.base, args.head, args.repo_root)
        else:
            ap.error("provide --base and --head, or --head-file")
            return 2
    except (OSError, RuntimeError, yaml.YAMLError) as exc:
        print(f"::error::cost-resource-guard could not run: {exc}")
        return 2
    for w in warnings:
        print(f"WARN {w}")
    return run(findings, approved, annotate)


if __name__ == "__main__":
    sys.exit(main())
