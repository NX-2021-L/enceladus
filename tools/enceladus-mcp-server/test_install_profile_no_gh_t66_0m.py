"""ENC-TSK-T66-0M (plan ENC-PLN-109, surface S6): install_profile.sh no longer tells a session to run gh
or to paste the CCI into the pull request body by hand.

Every run of the installer here is in a temporary HOME, a temporary workspace and a temporary
settings directory, offline (no smoke test), with no credentials: nothing touches the real home.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

INSTALL = Path(__file__).resolve().parent / "install_profile.sh"
POINTER = (
    "Code and GitHub: use the Enceladus connector and follow its instructions and agents.md\n"
    "§github. Read code before describing it. Never use a GitHub app, a gh login or a token.\n"
)

CARD = "with a live delivery lease (io grants it by approving a delivery_lease card), `github.pr.open` writes the CCI in the body; without one, the PR body must carry it"
GH_RULE = "For GitHub, use the Enceladus connector (`agents.md` §github), never a `gh` login"
D9_ROW = (
    "| Run `git` from the task worktree CWD. For GitHub, use the Enceladus connector (`agents.md` §github), "
    "never a `gh` login | Avoid wrong-repo commands, shared-checkout mutations and stray GitHub credentials |"
)
# What an old rendered file said, and what no rendered text may say now.
OLD_LINES = (
    "Run `git` / `gh` from the task worktree CWD",
    "put CCI-... in the PR body.",
    "- Put the `CCI-...` token in the PR body before opening or updating the PR.",
    "| Put `CCI-...` in the PR body | `PR Commit Gate` rejects PRs without it |",
    "after only editing the PR body",
    "| Re-run with care after PR body edits |",
    "if the CCI or body changed, push or update the PR before assuming the gate saw it",
)


def _install(tmp_path: Path):
    home = tmp_path / "home"
    ws = tmp_path / "workspace"
    home.mkdir(exist_ok=True)
    ws.mkdir(exist_ok=True)
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(home),
        "ENCELADUS_WORKSPACE_ROOT": str(ws),
        "ENCELADUS_MCP_CLAUDE_SETTINGS_DIR": str(home / ".claude"),
        "ENCELADUS_MCP_CODEX_SETTINGS_DIR": str(home / ".codex"),
        "ENCELADUS_MCP_PYTHON_BIN": sys.executable,
        "ENCELADUS_ALLOW_KEYLESS_PROFILE": "true",
        "ENCELADUS_SKIP_MCP_SMOKE_TEST": "true",
    }
    done = subprocess.run(["bash", str(INSTALL)], env=env, capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stdout + done.stderr
    return home, ws


def _rendered(tmp_path: Path) -> dict[str, str]:
    home, ws = _install(tmp_path)
    return {
        "codex_global_agents": (home / ".codex" / "AGENTS.md").read_text(encoding="utf-8"),
        "workspace_agents": (ws / "AGENTS.md").read_text(encoding="utf-8"),
        "claude_global": (home / ".claude" / "CLAUDE.md").read_text(encoding="utf-8"),
        "codex_config": (home / ".codex" / "config.toml").read_text(encoding="utf-8"),
    }


def test_the_installer_never_touches_the_real_home(tmp_path):
    before = os.environ.get("HOME", "")
    _install(tmp_path)
    assert os.environ.get("HOME", "") == before
    assert (tmp_path / "home" / ".claude" / "CLAUDE.md").exists()
    assert str(tmp_path) not in before


@pytest.mark.parametrize("name", ["codex_global_agents", "workspace_agents", "claude_global", "codex_config"])
def test_no_rendered_text_tells_a_session_to_run_gh_or_paste_the_cci(tmp_path, name):
    text = _rendered(tmp_path)[name]
    for old in OLD_LINES:
        assert old not in text, f"{name} still says: {old}"
    # `gh` may only appear as the thing never to use.
    for line in text.splitlines():
        if re.search(r"\bgh\b", line):
            assert re.search(r"never (a|use)\b.*\bgh\b|\bgh login or a token|never a `gh` login", line), f"{name}: {line}"


def test_the_codex_startup_block_says_when_the_pull_request_body_carries_the_cci(tmp_path):
    text = _rendered(tmp_path)["codex_config"]
    assert CARD in text
    assert "put CCI-... in the PR body." not in text


def test_the_codex_global_agents_text_uses_the_connector_and_the_delivery_card_wording(tmp_path):
    text = _rendered(tmp_path)["codex_global_agents"]
    assert f"- The PR body must include the `CCI-...` token before `PR Commit Gate` will pass; {CARD}." in text
    assert f"- Run `git` from the task worktree CWD, not the shared main checkout. {GH_RULE}." in text
    assert "push a new commit or call `github.pr.update_branch` before assuming the gate saw a change." in text


def test_the_workspace_agents_text_uses_the_connector_and_the_delivery_card_wording(tmp_path):
    text = _rendered(tmp_path)["workspace_agents"]
    assert f"- The `CCI-...` token goes in the PR body: {CARD}." in text
    assert f"- Run `git` from the task worktree CWD so branch and commit commands target the right repo state. {GH_RULE}." in text
    assert "- Re-running PR workflows can use stale payloads; push a new commit or call `github.pr.update_branch` before assuming the CCI gate saw a change." in text


def test_the_claude_text_has_the_approved_gh_row_and_the_delivery_card_wording(tmp_path):
    text = _rendered(tmp_path)["claude_global"]
    assert D9_ROW in text  # exactly the text io approved for his own file
    assert f"| Put `CCI-...` in the PR body: {CARD} | `PR Commit Gate` rejects PRs without it |" in text
    assert "| Push a new commit or call `github.pr.update_branch` after any body or CCI change | GitHub workflow payloads can lag body-only updates |" in text
    # the other rows are untouched
    assert "| Set `components` + `transition_type` before `checkout_task` |" in text
    assert "| Merge or rebase `origin/main` before merge |" in text


def test_the_script_source_has_no_instruction_to_run_gh_left():
    source = INSTALL.read_text(encoding="utf-8")
    for old in OLD_LINES:
        assert old not in source, old
    assert "`git` / `gh`" not in source


# ------------------------------------------------------------ a host with an existing file is not rewritten

CURRENT_OLD_CLAUDE = (
    "# Enceladus Claude Bootstrap\n\nSource: `governance://agents/bootstrap-template.md`\nManaged MCP profile: remote HTTP\n"
    "Remote URL: `https://mcp.example.net`\n\n## Session Init\n\n5. `governance_get(\"agents/lifecycle-primer.md\")`\n\n"
    "## Git Lifecycle Quick Reference\n\n<!-- ENCELADUS_GIT_LIFECYCLE_QUICK_REFERENCE -->\n\n"
    "| Rule | Why |\n| --- | --- |\n| Put `CCI-...` in the PR body | `PR Commit Gate` rejects PRs without it |\n"
    "| Run `git` / `gh` from the task worktree CWD | Avoid wrong-repo commands and shared-checkout mutations |\n"
    "| Re-run with care after PR body edits | GitHub workflow payloads can lag body-only updates |\n\n"
    "## Documents and handoffs (the owner's own section)\n\n- Save every brief with documents.put.\n"
)
CURRENT_OLD_AGENTS = (
    "# Codex Bootstrap\n\nManaged MCP profile: remote HTTP. bootstrap-template.md and lifecycle-primer.md are loaded at start.\n"
    "Remote URL: `https://mcp.example.net`\n\n## Git Lifecycle Quick Reference\n\n"
    "- Run `git` / `gh` from the task worktree CWD, not the shared main checkout.\n"
    "- The PR body must include the `CCI-...` token before `PR Commit Gate` will pass.\n"
)


def _seed_existing(tmp_path: Path):
    home = tmp_path / "home"
    ws = tmp_path / "workspace"
    (home / ".claude").mkdir(parents=True)
    (home / ".codex").mkdir(parents=True)
    ws.mkdir()
    files = {
        home / ".claude" / "CLAUDE.md": CURRENT_OLD_CLAUDE,
        home / ".codex" / "AGENTS.md": CURRENT_OLD_AGENTS,
        ws / "AGENTS.md": CURRENT_OLD_AGENTS,
    }
    for path, body in files.items():
        path.write_bytes(body.encode("utf-8"))
    return files


def test_a_host_with_a_current_file_keeps_it_byte_for_byte_except_the_pointer_line(tmp_path):
    files = _seed_existing(tmp_path)
    original = {p: p.read_bytes() for p in files}
    _install(tmp_path)
    for path, before in original.items():
        after = path.read_bytes().decode("utf-8")
        # Removing exactly the inserted pointer lines gives back the original, byte for byte.
        assert before.decode("utf-8") != after  # the pointer line was added...
        stripped = after.replace("\n" + POINTER, "", 1)
        assert stripped.encode("utf-8") == before, path.name  # ...and nothing else changed
        # The old lines are still there: an existing file is not rewritten by this change.
        assert "gh" in after and ("`git` / `gh`" in after or "Put `CCI-...` in the PR body |" in after)
        assert list(path.parent.glob(path.name + ".bak-*"))  # the dated copy ensure_pointer_line makes


def test_a_second_run_on_the_same_host_changes_nothing(tmp_path):
    files = _seed_existing(tmp_path)
    _install(tmp_path)
    once = {p: p.read_bytes() for p in files}
    backups = {p: sorted(x.name for x in p.parent.glob(p.name + ".bak-*")) for p in files}
    _install(tmp_path)
    for path in files:
        assert path.read_bytes() == once[path]
        assert sorted(x.name for x in path.parent.glob(path.name + ".bak-*")) == backups[path]
