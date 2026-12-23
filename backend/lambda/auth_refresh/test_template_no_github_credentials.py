"""ENC-TSK-T63-0F: auth_refresh carries no GitHub App credential in its template.

ENC-TSK-T62 removed the browser token route, so this function mints nothing. A
function that mints nothing must not be able to read the App key (BRD
DOC-DAA271DB76AF, tenet 1, D-08). These tests read 02-compute.yaml as text and
hold: no GITHUB_* variable on AuthRefreshFunction, no Secrets Manager grant on
either App key secret name on AuthRefreshRole, and no shared layer, because
nothing in auth_refresh imports enceladus_shared. Nothing here calls AWS.
"""
import pathlib
import re

HERE = pathlib.Path(__file__).resolve().parent
TEMPLATE = HERE.parents[2] / "infrastructure" / "cloudformation" / "02-compute.yaml"


def _resource(name: str) -> str:
    text = TEMPLATE.read_text()
    start = text.index(f"\n  {name}:\n") + 1
    nxt = re.search(r"\n  [A-Za-z0-9]+:\n", text[start + len(name) + 4:])
    end = start + len(name) + 4 + nxt.start() if nxt else len(text)
    return text[start:end]


def _without_comments(block: str) -> str:
    return "\n".join(line for line in block.splitlines() if not line.lstrip().startswith("#"))


def test_function_has_no_github_variable():
    block = _without_comments(_resource("AuthRefreshFunction"))
    assert "GITHUB_" not in block
    assert "GitHubAppId" not in block
    assert "GitHubInstallationId" not in block
    assert "github-app" not in block


def test_function_has_no_shared_layer():
    block = _without_comments(_resource("AuthRefreshFunction"))
    assert "SharedLayerArn" not in block
    # nothing in the function imports the shared layer, so the layer must stay off
    for name in ("lambda_function.py", "passkeys.py"):
        assert "enceladus_shared" not in (HERE / name).read_text()


def test_role_has_no_secrets_manager_grant():
    block = _without_comments(_resource("AuthRefreshRole"))
    assert "secretsmanager" not in block
    assert "SecretsManagerGitHubApp" not in block
    assert "devops/github-app/private-key" not in block
    assert "devops/github-app/enceladus-private-key" not in block
    assert "devops/github-app" not in block
