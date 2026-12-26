"""ENC-TSK-U51 (ENC-ISS-991 remainder): backend/lambda suites run only under pytest in CI.

The live-request guard (backend/lambda/conftest.py behind backend/lambda/pytest.ini, ENC-TSK-U46) is a
pytest mechanism. `python -m unittest` reads neither file, so a suite started that way has no guard and
no fakes. This test scans every workflow, shell script and deploy script and fails when one starts
unittest against backend/lambda, in any of these forms:

  1. by file path:            python3 -m unittest backend/lambda/<fn>/test_x.py
  2. by module path:          python3 -m unittest backend.lambda.<fn>.test_x
  3. by discover on a folder: python3 -m unittest discover -s backend/lambda/<fn>
  4. after changing into a function folder in the same step (also inside `( cd ... && ... )`).

PLANTED cases prove the scanner can go red; negative controls prove that unittest runs on tools/ and
pytest runs on backend/lambda are not flagged. A developer typing unittest in their own shell is not
covered (written down in ENC-ISS-991).
"""
import pathlib
import re
import textwrap

REPO = pathlib.Path(__file__).resolve().parents[3]

_UNITTEST = re.compile(r"(?:^|[\s;&|(])-m\s+unittest\b|\bpython3?\s+-m\s+unittest\b")
_LAMBDA_PATH = re.compile(r"backend[/.]lambda\b")
_CD = re.compile(r"(?:^|[\s;&|(])cd\s+(?:--\s+)?(\S+)")
_STEP_START = re.compile(r"^\s*-\s+(name|uses|run):")
_SPLIT = re.compile(r"&&|\|\||;|\|")


def _segments(line):
    return [s.strip() for s in _SPLIT.split(line) if s.strip()]


def find_unittest_on_lambda(text):
    """Return [(line_number, line)] of lines that start unittest against backend/lambda."""
    offences = []
    in_lambda = False  # the shell's working directory is inside backend/lambda (this step, no subshell)
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if _STEP_START.match(raw):
            in_lambda = False  # a new workflow step starts in the repository root
        if not line or line.startswith("#"):
            continue
        subshell = "(" in line and re.search(r"\(\s*cd\b", line) is not None
        local_in_lambda = in_lambda
        hit = False
        for segment in _segments(line.lstrip("- ").replace("(", " ").replace(")", " ")):
            cd = _CD.search(" " + segment)
            if cd and segment.lstrip().startswith("cd"):
                target = cd.group(1).strip("'\"")
                local_in_lambda = bool(_LAMBDA_PATH.search(target)) or (
                    local_in_lambda and not target.startswith(("/", "~", "$", "tools", "..")) and target != "-"
                )
                continue
            if _UNITTEST.search(" " + segment) and (_LAMBDA_PATH.search(segment) or local_in_lambda):
                hit = True
        if hit:
            offences.append((number, raw.rstrip()))
        if not subshell:
            in_lambda = local_in_lambda
    return offences


def _scan_files():
    patterns = [
        ".github/**/*.yml", ".github/**/*.yaml", "tools/**/*.sh", "infrastructure/**/*.sh",
        "backend/lambda/**/*.sh", "scripts/**/*.sh", "*.sh", "Makefile",
    ]
    seen = set()
    for pattern in patterns:
        for path in REPO.glob(pattern):
            if path.is_file() and "node_modules" not in path.parts and path not in seen:
                seen.add(path)
                yield path


# ---- planted cases: each one MUST be flagged -------------------------------------------------------
PLANTED = {
    "by file path": "          python3 -m unittest backend/lambda/shared_layer/test_github_app_auth.py -v\n",
    "by module path": "          python3 -m unittest backend.lambda.shared_layer.test_github_app_auth\n",
    "by discover on a function folder": "          python3 -m unittest discover -s backend/lambda/graph_sync -p 'test_*.py'\n",
    "after cd into a function folder (own line)": textwrap.dedent(
        """\
        - name: suite
          run: |
            cd backend/lambda/graph_sync
            python3 -m unittest discover
        """
    ),
    "after cd into a function folder (&&)": "          cd backend/lambda/graph_sync && python3 -m unittest -q\n",
    "after cd into a function folder (subshell)": "          (cd backend/lambda/graph_sync && python3 -m unittest -q)\n",
    "after cd into a subfolder of a function folder": textwrap.dedent(
        """\
        - name: suite
          run: |
            cd backend/lambda/document_api
            cd tests
            python3 -m unittest
        """
    ),
}

# ---- negative controls: none of these may be flagged ----------------------------------------------
ALLOWED = {
    "unittest on tools by module": "          python3 -m unittest tools.test_compute_affected_targets -v\n",
    "unittest on tools after cd tools": "          cd tools && python3 -m unittest discover\n",
    "pytest on a function folder": "          python3 -m pytest backend/lambda/code_read -q -p no:cacheprovider\n",
    "pytest after cd into a function folder": "          cd backend/lambda/graph_sync && python3 -m pytest -q\n",
    "the step after a cd starts in the root again": textwrap.dedent(
        """\
        - name: first
          run: |
            cd backend/lambda/graph_sync
            python3 -m pytest -q
        - name: second
          run: |
            python3 -m unittest tools.test_verify_component_closure
        """
    ),
    "a subshell cd does not leak to the next line": textwrap.dedent(
        """\
        - name: both
          run: |
            (cd backend/lambda/graph_sync && python3 -m pytest -q)
            python3 -m unittest tools.test_verify_component_closure
        """
    ),
    "a comment that names the form": "          # python3 -m unittest backend/lambda/x/test_y.py is refused\n",
}


def test_every_planted_form_is_flagged():
    for label, text in PLANTED.items():
        assert find_unittest_on_lambda(text), f"the scanner missed the planted case: {label}"


def test_no_negative_control_is_flagged():
    for label, text in ALLOWED.items():
        assert not find_unittest_on_lambda(text), f"the scanner flagged an allowed case: {label}: {find_unittest_on_lambda(text)}"


def test_a_planted_case_inside_a_workflow_makes_the_repository_scan_fail():
    # The same scanner, fed one real-looking step, goes red; this is what a pull request that adds such a
    # step would see.
    step = textwrap.dedent(
        """\
        jobs:
          t:
            steps:
              - name: suite
                run: |
                  python3 -m unittest backend/lambda/shared_layer/test_github_app_auth.py -v
        """
    )
    offences = find_unittest_on_lambda(step)
    assert offences and offences[0][0] == 6


def test_no_workflow_or_script_runs_unittest_against_backend_lambda():
    bad = []
    scanned = 0
    for path in _scan_files():
        scanned += 1
        for number, line in find_unittest_on_lambda(path.read_text(errors="replace")):
            bad.append(f"{path.relative_to(REPO)}:{number}: {line.strip()}")
    assert scanned > 10, "the scan found almost no files: wrong repository root?"
    assert not bad, (
        "backend/lambda suites must run under pytest: the live-request guard (conftest.py + pytest.ini) "
        "loads only there (ENC-ISS-991):\n  " + "\n  ".join(bad)
    )
