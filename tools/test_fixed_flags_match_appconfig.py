"""ENC-TSK-T77-0F: the template's ENABLE_* settings equal the AppConfig profiles they replace.

For every flag a function reads, the value it gets from the template (no
AppConfig extension) must equal the value it got from the profile.
"""
import ast
import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
TEMPLATE = (REPO / "infrastructure/cloudformation/02-compute.yaml").read_text()
PROFILES = json.loads((REPO / "tools/fixtures/appconfig_feature_flags.json").read_text())

SERVER = "tools/enceladus-mcp-server/server.py"
# template resource -> (sources whose flag reads it runs, planes it serves)
FUNCTIONS = {
    "CoordinationApiFunction": (["backend/lambda/coordination_api/lambda_function.py", SERVER], ["production", "gamma"]),
    "TrackerMutationFunction": (["backend/lambda/tracker_mutation/lambda_function.py"], ["production", "gamma"]),
    "EnceladusMcpCodeGammaFunction": ([SERVER], ["gamma"]),  # gamma function, production stack
}


def _block(name: str) -> str:
    start = TEMPLATE.index(f"\n  {name}:\n") + 1
    end = re.compile(r"\n  [A-Za-z0-9]+:\n|\n  #").search(TEMPLATE, start + 5).start()
    return TEMPLATE[start:end]


def _reads(path: str) -> list:
    """(flag, env_fallback, default) for every flag read in a source file."""
    out = []
    for node in ast.walk(ast.parse((REPO / path).read_text())):
        if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "_appconfig_flag" and node.args:
            kw = {k.arg: k.value.value for k in node.keywords if isinstance(k.value, ast.Constant)}
            out.append((node.args[0].value, kw.get("env_fallback"), kw.get("default", False)))
    return out


def _setting(block: str, name: str, plane: str) -> str:
    match = re.search(rf"^          {name}: (.*)$", block, re.M)
    if not match:
        return ""
    value = match.group(1).strip()
    if value == '!If [IsGamma, "true", !Ref "AWS::NoValue"]':
        return "true" if plane == "gamma" else ""
    assert value in ('"true"', '"false"'), f"{name}: unexpected form {value}"
    return value.strip('"')


def test_every_flag_read_names_a_fallback_setting():
    for sources, _ in FUNCTIONS.values():
        for path in sources:
            reads = _reads(path)
            assert reads, path
            assert all(env for _, env, _ in reads), path


def test_template_settings_give_the_profile_values():
    for function, (sources, planes) in FUNCTIONS.items():
        block = _block(function)
        for plane in planes:
            profile = PROFILES[plane]["flags"]
            for path in sources:
                for flag, env, default in _reads(path):
                    raw = _setting(block, env, plane)
                    fixed = raw == "true" if raw else default
                    assert fixed == profile.get(flag, default), (function, plane, flag, env)


def test_the_three_functions_have_no_appconfig_layer_or_settings():
    for function in FUNCTIONS:
        block = _block(function)
        assert "AppConfigExtensionLayerArn" not in block, function
        assert not re.search(r"^\s+APPCONFIG_", block, re.M), function
