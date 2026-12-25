#!/usr/bin/env python3
"""Fail when a Lambda attaches the AppConfig extension layer but reads no flags.

WHY (ENC-PLN-110 / ENC-TSK-T77, BRD DOC-774BAB81A00A section 5.2 E-B5)
AppConfig bills per "configuration received". Every function carrying the
AppConfig extension layer polls on its own interval whether or not its code
ever asks for a flag. About 27 functions carried the layer and read nothing.
This guard keeps that from returning: a function in 02-compute.yaml may attach
`AppConfigExtensionLayerArnArm64` only if its source directory contains a flag
read marker (enceladus_shared.appconfig_flags, the extension's localhost:2772
endpoint, or the APPCONFIG_* env reads).

Source dir resolution: envs/gamma.yaml function_name_map (function name ->
backend/lambda dir), plus SOURCE_DIR_OVERRIDES for functions that package code
from elsewhere. An attaching function whose dir cannot be resolved FAILS: an
omission must not pass as a decision.

    python3 tools/assert_flag_layer_only_where_flags_read.py
    python3 tools/assert_flag_layer_only_where_flags_read.py --self-test
"""
from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Dict, List, Optional

import yaml

REPO = Path(__file__).resolve().parents[1]
TEMPLATE = REPO / "infrastructure/cloudformation/02-compute.yaml"
GAMMA_ENV = REPO / "envs/gamma.yaml"
LAMBDA_ROOT = REPO / "backend/lambda"
LAYER_REF = "AppConfigExtensionLayerArnArm64"
# The layer is attached via `- !Ref AppConfigExtensionLayerArnArm64` only.
ATTACH_RE = re.compile(r"^\s+- !Ref AppConfigExtensionLayerArnArm64\s*$", re.M)
MARKER_RE = re.compile(r"appconfig_flags|localhost:\{?_?[A-Za-z_]*\}?.*2772|\b2772\b|APPCONFIG_APPLICATION")
# Functions whose deployed code is not simply backend/lambda/<mapped dir>.
# mcp_code packages tools/enceladus-mcp-server/server.py, which reads flags.
SOURCE_DIR_OVERRIDES: Dict[str, List[str]] = {
    "enceladus-mcp-code-gamma": ["tools/enceladus-mcp-server"],
}


def _resources(text: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    parts = re.split(r"(?m)^(?=  [A-Za-z0-9]+:\s*$)", text)
    for p in parts:
        m = re.match(r"  ([A-Za-z0-9]+):", p)
        if m and "Type: AWS::Lambda::Function" in p:
            out[m.group(1)] = p
    return out


def _fn_name(block: str) -> Optional[str]:
    m = re.search(r"^\s+FunctionName:\s*(.*)$", block, re.M)
    if not m:
        return None
    return m.group(1).replace("!Sub", "").replace("${EnvironmentSuffix}", "").strip(' "')


def _reads_flags(dirs: List[Path]) -> bool:
    for d in dirs:
        for f in d.rglob("*.py"):
            if f.name.startswith("test_") or f.name == "conftest.py":
                continue
            if MARKER_RE.search(f.read_text(errors="ignore")):
                return True
    return False


def check(template_text: str) -> List[str]:
    gamma = yaml.safe_load(GAMMA_ENV.read_text())["function_name_map"]
    rev = {}
    for d, names in gamma.items():
        for n in str(names).split(","):
            rev[n.strip().replace("-gamma", "")] = d
    problems = []
    for logical, block in _resources(template_text).items():
        if not ATTACH_RE.search(block):
            continue
        fn = _fn_name(block) or logical
        if fn in SOURCE_DIR_OVERRIDES or f"{fn}-gamma" in SOURCE_DIR_OVERRIDES:
            dirs = [REPO / x for x in SOURCE_DIR_OVERRIDES.get(fn, SOURCE_DIR_OVERRIDES.get(f"{fn}-gamma"))]
        elif fn in rev:
            dirs = [LAMBDA_ROOT / rev[fn]]
        else:
            problems.append(f"{logical} ({fn}): source dir unresolved; add to envs/gamma.yaml map or SOURCE_DIR_OVERRIDES")
            continue
        if not _reads_flags(dirs):
            problems.append(f"{logical} ({fn}): attaches {LAYER_REF} but no flag read found in {[str(d.relative_to(REPO)) for d in dirs]}")
    return problems


def main() -> int:
    if "--self-test" in sys.argv:
        return self_test()
    probs = check(TEMPLATE.read_text())
    for p in probs:
        print("FAIL", p)
    if probs:
        return 1
    print("OK: every function attaching the AppConfig extension layer reads flags")
    return 0


def self_test() -> int:
    text = TEMPLATE.read_text()
    assert not check(text), "positive control failed on committed template"
    # negative control: re-attach the layer to ProjectServiceFunction (reads no flags).
    parts = re.split(r"(?m)^(?=  [A-Za-z0-9]+:\s*$)", text)
    mutated = []
    for p in parts:
        if p.startswith("  ProjectServiceFunction:"):
            p = p.replace("        - !Ref SharedLayerArn\n", f"        - !Ref SharedLayerArn\n        - !Ref {LAYER_REF}\n", 1)
        mutated.append(p)
    probs = check("".join(mutated))
    assert len(probs) == 1 and "ProjectServiceFunction" in probs[0], probs
    print("self-test OK (positive control green, negative control red on ProjectServiceFunction)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
