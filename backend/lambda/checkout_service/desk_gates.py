"""desk_gates.py -- may the desk start, re-start or cancel a run on a repo's production branch? (ENC-TSK-U07)

DOC-0084FDA399CA gaps G3 and G4, with io's decisions of 2026-12-24 (relayed by the lead): the desk may start, re-start or
cancel a run of a deploy workflow on the production branch on io's word, but only through the DECISION ORDER below, and
approving or rejecting a run that waits at an Environment stays io's, always (``ENVIRONMENT_GATE_IS_IOS`` in desk_runs).

The decision order, for the registered repo of the calling task:

1. DENY-LIST. A workflow the desk never touches (desk_runs.IOS_WORKFLOWS and prefixes, until io lists them) is refused
   by the caller before this module is asked.
2. GATE PROVEN AT CALL TIME. Which jobs are production jobs is the repo's own reviewed classification, the baseline that
   tools/prod_gate_coverage_guard.py enforces in CI (tools/prod_gate_baseline.json), read at the production ref and never
   from the caller. The workflow file is read at the production ref too, and every reusable workflow it calls in the same
   repo. Every job the baseline lists as a production job (gated_jobs) must name an Environment, as a literal, or as an
   expression this module can evaluate completely (string literals, vars.NAME, the dispatch inputs the call will send,
   github.ref / ref_name / event_name, ``&&`` ``||`` ``!`` ``==`` ``!=`` and startsWith/endsWith/contains). Any other
   reference (needs.*, matrix.*, steps.*, env.*, secrets.*) cannot be proven and refuses. Each Environment that results
   must exist, carry a required-reviewers rule with at least one reviewer, and not allow admin bypass. A workflow the
   baseline does not cover, or a baseline that cannot be read, is not proven. BACKSTOP: a job the baseline lets run
   ungated (plan, preflight, build) is refused if its commands contain a write call from WRITE_CALL_PATTERNS. Then, and
   only then, io's word starts the run, because the run will wait for io's click at that Environment before it can
   change anything.
3. RUN MARK. If the gate is not proven: a repo whose registry entry says run_mark io_word and has NO separate working
   branch (code_repos.effective_run_mark) is allowed on io's word alone. Never enceladus.
4. Otherwise the call is refused with a code that names the missing piece and whose step it is.

The rights this module asks GitHub for are the least that do the reading: contents read (the workflow file),
environments read (the protection rules) and actions variables read (a vars.NAME). It never writes.
"""

from __future__ import annotations

import base64
import json
import re
import urllib.parse
from typing import Any, Dict, List, Mapping, Optional, Set, Tuple

import desk_writes as _dw
from desk_writes import Caller, DeskWriteError, Deps, _fail, _perm

try:  # PyYAML ships with the function (requirements.txt); without it nothing can be proven and every call is refused
    import yaml as _yaml
except ImportError:  # pragma: no cover
    _yaml = None

#: The one token this module reads with. No write right, no workflows right, no deployments right.
GATE_READ_PERMISSIONS: Mapping[str, str] = {"contents": "read", "environments": "read", "actions_variables": "read"}

MAX_WORKFLOW_BYTES = 400_000
MAX_CALL_DEPTH = 3
MAX_WORKFLOWS_READ = 12

RULE_GATE = "gate_proven"
RULE_MARK = "run_mark"

GATE_RULE_TEXT = (
    "On a repo with a separate working branch (enceladus) the desk starts, re-starts or cancels a run on the production "
    "branch only when the workflow's gate is proven at call time: every job that takes cloud credentials or deploys "
    "waits at a protected Environment, so nothing changes until io approves it on GitHub himself."
)
RUN_MARK_TEXT = (
    "On a repo with no separate working branch, io may switch the desk on for deploy runs on the production branch by "
    "setting run_mark io_word on the repo's registry entry (the path that sets merge_mark). The desk cannot set it."
)

_EXPR_RE = re.compile(r"^\s*\$\{\{(.*)\}\}\s*$", re.S)
BASELINE_PATH = "tools/prod_gate_baseline.json"
#: The one addition to the baseline's shape (ENC-TSK-U07): an entry may list reviewed exceptions to the write-call backstop as
#: "ungated_write_steps": [{"job": ..., "step": <step name>, "reason": <why it is safe ungated>}]. The reason is required.

#: The write calls that a job the baseline lets run ungated (plan, preflight, build) must not contain. One constant, one
#: test per entry (test_desk_gates_u07.py). Each pattern is applied to a job's run text with line continuations joined.
#: ``aws cloudformation deploy`` is a write unless the same command says --no-execute-changeset (a plan); creating a change set is
#: a plan. ``aws s3 cp|sync|mv`` is a write when its last argument is an s3:// destination.
_AWS = r"(?:^|[\s;&|(`$])aws\s+(?:--[a-z0-9-]+(?:[ =]\S+)?\s+)*"
WRITE_CALL_PATTERNS: Tuple[Tuple[str, "re.Pattern[str]"], ...] = (
    ("cloudformation-deploy-and-execute", re.compile(_AWS + r"cloudformation\s+(?:deploy(?!(?:(?!\n)[^\n])*--no-execute-changeset)|execute-change-set|create-stack|update-stack|delete-stack|continue-update-rollback|cancel-update-stack|import-stack|set-stack-policy|create-stack-set|update-stack-set|delete-stack-set)")),
    ("lambda-writes", re.compile(_AWS + r"lambda\s+(?:update-|publish-|create-|delete-|put-|add-permission|remove-permission|invoke)")),
    ("s3-writes", re.compile(_AWS + r"(?:s3\s+(?:rm|rb|mb)\b|s3api\s+(?:put-|delete-|copy-|create-|upload-|complete-|abort-))")),
    ("iam-writes", re.compile(_AWS + r"iam\s+(?:create|put|attach|detach|delete|update|add|remove|tag|untag|set|upload|enable|disable|change|reset|resync)-")),
    ("dynamodb-writes", re.compile(_AWS + r"dynamodb\s+(?:put-item|update-item|delete-item|batch-write-item|transact-write-items|create-|update-|delete-|restore-|import-)")),
    ("ssm-secrets-events-writes", re.compile(_AWS + r"(?:ssm\s+(?:send-command|put-parameter|delete-parameter|start-automation-execution)|secretsmanager\s+(?:create|put|update|delete|rotate|restore)-|events\s+(?:put|delete|remove|enable|disable)-|scheduler\s+(?:create|update|delete)-)")),
    ("edge-and-api-writes", re.compile(_AWS + r"(?:cloudfront\s+(?:create|update|delete)-|apigateway\s+(?:create|update|delete|put)-|apigatewayv2\s+(?:create|update|delete|reset)-|sqs\s+(?:send-message|purge-queue|delete-queue|create-queue)|sns\s+(?:publish|delete-topic|create-topic)|ec2\s+(?:run|terminate|stop|start|create|delete|modify|authorize|revoke)-|kms\s+(?:create|disable|schedule|put|schedule-key-deletion)-|codedeploy\s+(?:create-deployment|stop-deployment|put-)|logs\s+(?:create|delete|put)-|appconfig(?:data)?\s+(?:start-deployment|create|update|delete))")),
)


class Unprovable(Exception):
    """An expression or a reference the evaluator will not guess at."""


# ---------------------------------------------------------------------------- the expression evaluator


def _tokens(src: str) -> List[Tuple[str, Any]]:
    out: List[Tuple[str, Any]] = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c.isspace():
            i += 1
        elif c == "'":
            j, buf = i + 1, []
            while j < n:
                if src[j] == "'":
                    if j + 1 < n and src[j + 1] == "'":
                        buf.append("'")
                        j += 2
                        continue
                    break
                buf.append(src[j])
                j += 1
            if j >= n:
                raise Unprovable("unterminated string")
            out.append(("str", "".join(buf)))
            i = j + 1
        elif src.startswith(("&&", "||", "==", "!="), i):
            out.append(("op", src[i:i + 2]))
            i += 2
        elif c in "!(),":
            out.append(("op", c))
            i += 1
        elif c.isdigit() or (c == "-" and i + 1 < n and src[i + 1].isdigit()):
            m = re.match(r"-?\d+(?:\.\d+)?", src[i:])
            out.append(("num", float(m.group(0))))
            i += len(m.group(0))
        elif c.isalpha() or c == "_":
            m = re.match(r"[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_-]*)*", src[i:])
            out.append(("name", m.group(0)))
            i += len(m.group(0))
        else:
            raise Unprovable(f"unsupported character {c!r}")
    return out


def _truthy(v: Any) -> bool:
    return not (v is None or v is False or v == 0 or v == "")


def _eq(a: Any, b: Any) -> bool:
    if isinstance(a, str) and isinstance(b, str):
        return a.lower() == b.lower()
    if isinstance(a, bool) or isinstance(b, bool):
        return str(a).lower() == str(b).lower()
    return a == b


class _Eval:
    def __init__(self, toks: List[Tuple[str, Any]], ctx: "Context"):
        self.t, self.i, self.ctx = toks, 0, ctx

    def peek(self) -> Optional[Tuple[str, Any]]:
        return self.t[self.i] if self.i < len(self.t) else None

    def take(self) -> Tuple[str, Any]:
        tok = self.peek()
        if tok is None:
            raise Unprovable("unexpected end of expression")
        self.i += 1
        return tok

    def expect(self, value: str) -> None:
        if self.take() != ("op", value):
            raise Unprovable(f"expected {value!r}")

    def run(self) -> Any:
        v = self.or_()
        if self.peek() is not None:
            raise Unprovable("trailing tokens")
        return v

    def or_(self) -> Any:
        v = self.and_()
        while self.peek() == ("op", "||"):
            self.take()
            r = self.and_()
            v = v if _truthy(v) else r
        return v

    def and_(self) -> Any:
        v = self.not_()
        while self.peek() == ("op", "&&"):
            self.take()
            r = self.not_()
            v = r if _truthy(v) else v
        return v

    def not_(self) -> Any:
        if self.peek() == ("op", "!"):
            self.take()
            return not _truthy(self.not_())
        return self.cmp_()

    def cmp_(self) -> Any:
        v = self.primary()
        tok = self.peek()
        if tok in (("op", "=="), ("op", "!=")):
            self.take()
            r = self.primary()
            return _eq(v, r) if tok[1] == "==" else not _eq(v, r)
        return v

    def primary(self) -> Any:
        kind, val = self.take()
        if kind in ("str", "num"):
            return val
        if kind == "op" and val == "(":
            v = self.or_()
            self.expect(")")
            return v
        if kind == "name":
            low = val.lower()
            if low in ("true", "false"):
                return low == "true"
            if low == "null":
                return None
            if self.peek() == ("op", "("):
                self.take()
                args: List[Any] = []
                if self.peek() != ("op", ")"):
                    args.append(self.or_())
                    while self.peek() == ("op", ","):
                        self.take()
                        args.append(self.or_())
                self.expect(")")
                return self.call(low, args)
            return self.ctx.lookup(val)
        raise Unprovable(f"unexpected token {val!r}")

    @staticmethod
    def call(name: str, args: List[Any]) -> Any:
        if name in ("startswith", "endswith", "contains") and len(args) == 2:
            a, b = str(args[0]).lower(), str(args[1]).lower()
            return a.startswith(b) if name == "startswith" else a.endswith(b) if name == "endswith" else b in a
        raise Unprovable(f"function {name} is not evaluated")


class Context:
    """What an expression may read. Everything else is unprovable. ``inputs`` None means the inputs of the run are not
    known (a re-run, a cancel): any reference to them is unprovable."""

    def __init__(self, ref: str, event: str, inputs: Optional[Mapping[str, str]], variables: "VarResolver"):
        self.ref, self.event, self.inputs, self.variables = ref, event, inputs, variables

    def lookup(self, path: str) -> Any:
        parts = path.split(".")
        head = parts[0].lower()
        if head == "vars" and len(parts) == 2:
            return self.variables.get(parts[1])
        if head == "inputs" and len(parts) == 2 or (head == "github" and len(parts) == 4 and parts[1] == "event" and parts[2] == "inputs"):
            if self.inputs is None:
                raise Unprovable(f"{path}: the inputs of this run are not known")
            return self.inputs.get(parts[-1], "")
        if path == "github.ref":
            return f"refs/heads/{self.ref}"
        if path == "github.ref_name":
            return self.ref
        if path == "github.event_name":
            return self.event
        raise Unprovable(f"{path} cannot be evaluated by the desk")


def evaluate(expr: str, ctx: Context) -> Any:
    return _Eval(_tokens(expr), ctx).run()


class VarResolver:
    """Repository variables, read on demand through the API with the contents/environments/variables token."""

    def __init__(self, deps: Deps, caller: Caller):
        self.deps, self.caller, self.cache = deps, caller, {}

    def get(self, name: str) -> str:
        if name not in self.cache:
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,99}", name):
                raise Unprovable(f"variable name {name!r} is not valid")
            status, data = _perm(self.deps, self.caller, GATE_READ_PERMISSIONS, "GET", f"/repos/{self.caller.repo}/actions/variables/{name}")
            if status == 404:
                raise Unprovable(f"repository variable {name} does not exist")
            if status != 200 or not isinstance(data, dict):
                raise _unreadable(status, data, f"the repository variable {name}")
            self.cache[name] = str(data.get("value") or "")
        return self.cache[name]


# ---------------------------------------------------------------------------- refusals


def _unreadable(status: int, data: Any, what: str) -> DeskWriteError:
    if status in (401, 403):
        return _fail(
            503, "GATE_CHECK_UNAVAILABLE",
            f"GitHub would not let the desk read {what} (HTTP {status}). The Enceladus GitHub App needs contents read, environments "
            "read and variables read on the repo; granting a permission is io's step. Nothing was done.",
            next_step_owner="io", upstream_status=status,
        )
    return _fail(503, "GATE_CHECK_UNAVAILABLE", f"the desk could not read {what} (HTTP {status}); nothing was done", upstream_status=status)


def gate_refusal(reason: str, **details: Any) -> DeskWriteError:
    return _fail(
        403, "GATE_NOT_PROVEN",
        f"the gate of this workflow is not proven, so the desk does not run it on the production branch: {reason}. " + GATE_RULE_TEXT,
        next_step_owner="io", reason=reason, **details,
    )


# ---------------------------------------------------------------------------- reading and analysing the workflow


def read_workflow(deps: Deps, caller: Caller, path: str, ref: str) -> Dict[str, Any]:
    """The parsed workflow at ``path`` on ``ref``. Refuses (GATE_CHECK_UNAVAILABLE) when it cannot be read or parsed."""
    if _yaml is None:
        raise _fail(503, "GATE_CHECK_UNAVAILABLE", "the desk cannot parse workflow files here (no YAML reader); nothing was done")
    status, data = _perm(
        deps, caller, GATE_READ_PERMISSIONS, "GET",
        f"/repos/{caller.repo}/contents/{urllib.parse.quote(path, safe='/')}?ref={urllib.parse.quote(ref, safe='')}",
    )
    if status == 404:
        raise gate_refusal(f"{path} does not exist on {ref}", workflow=path)
    if status != 200 or not isinstance(data, dict) or data.get("encoding") != "base64":
        raise _unreadable(status, data, f"the workflow file {path} on {ref}")
    try:
        raw = base64.b64decode(str(data.get("content") or ""))
    except Exception:  # noqa: BLE001
        raise gate_refusal(f"{path} could not be decoded", workflow=path)
    if len(raw) > MAX_WORKFLOW_BYTES:
        raise gate_refusal(f"{path} is larger than {MAX_WORKFLOW_BYTES} bytes", workflow=path)
    try:
        doc = _yaml.safe_load(raw.decode("utf-8"))
    except Exception:  # noqa: BLE001
        raise gate_refusal(f"{path} is not valid YAML", workflow=path)
    if not isinstance(doc, dict) or not isinstance(doc.get("jobs"), dict):
        raise gate_refusal(f"{path} has no jobs", workflow=path)
    return doc


def _perm_value(perms: Any, key: str) -> str:
    return str(perms.get(key) or "").lower() if isinstance(perms, dict) else ""


_S3_FLAGS = frozenset({"--recursive", "--dryrun", "--quiet", "--no-progress", "--delete", "--only-show-errors", "--follow-symlinks", "--no-follow-symlinks", "--no-guess-mime-type", "--exact-timestamps", "--size-only", "--no-sign-request"})
_S3_COPY_RE = re.compile(_AWS + r"s3\s+(?:cp|sync|mv)\b([^\n;&|]*)")


def _s3_copy_writes(text: str) -> bool:
    """aws s3 cp|sync|mv whose last argument is an s3:// destination (a download to disk is a read)."""
    for m in _S3_COPY_RE.finditer(text):
        tokens, args, skip = m.group(1).split(), [], False
        for tok in tokens:
            if skip:
                skip = False
            elif tok.startswith("--"):
                skip = "=" not in tok and tok not in _S3_FLAGS
            else:
                args.append(tok)
        if len(args) >= 2 and args[-1].strip("'\"").startswith("s3://"):
            return True
    return False


def _commands_only(run: str) -> str:
    """The run text with comment lines and echo/printf lines (messages that merely mention a command) dropped and line
    continuations joined, so only commands that would execute are matched."""
    kept = []
    for line in run.replace("\\\n", " ").split("\n"):
        stripped = line.strip()
        if stripped.startswith("#") or re.match(r"^(?:echo|printf)\b", stripped) or re.match(r"^\{?\s*echo\b", stripped):
            continue
        kept.append(line)
    return "\n".join(kept)


def job_write_calls(job: Mapping[str, Any], allowed_steps: Optional[Set[str]] = None) -> List[str]:
    """The names of the write-call patterns found in a job's run steps (empty when it only reads, plans or builds).
    ``allowed_steps``: names of steps the repo's reviewed baseline lists as allowed ungated writes (job, step, reason)."""
    found: List[str] = []
    for step in job.get("steps") or []:
        if not isinstance(step, dict):
            continue
        if allowed_steps and str(step.get("name") or "") in allowed_steps:
            continue
        text = _commands_only(str(step.get("run") or ""))
        for name, rx in WRITE_CALL_PATTERNS:
            if name not in found and rx.search(text):
                found.append(name)
        if "s3-copy-to-s3" not in found and _s3_copy_writes(text):
            found.append("s3-copy-to-s3")
    return found


def _env_expression(job: Mapping[str, Any]) -> Optional[str]:
    env = job.get("environment")
    if isinstance(env, dict):
        env = env.get("name")
    if env is None:
        return None
    return str(env)


def resolve_environment(raw: str, ctx: Context, where: str) -> str:
    m = _EXPR_RE.match(raw)
    if not m:
        if "${{" in raw:
            raise gate_refusal(f"the Environment of {where} mixes text and an expression ({raw!r}), which the desk does not evaluate")
        return raw.strip()
    try:
        value = evaluate(m.group(1), ctx)
    except Unprovable as exc:
        raise gate_refusal(f"the Environment of {where} is {raw!r}, which cannot be proven: {exc}", job=where)
    if not isinstance(value, str) or not value.strip():
        raise gate_refusal(f"the Environment of {where} ({raw!r}) evaluates to nothing for this call, so the job would run with no gate", job=where)
    return value.strip()


def check_environment(deps: Deps, caller: Caller, name: str, cache: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    if name in cache:
        return cache[name]
    status, data = _perm(deps, caller, GATE_READ_PERMISSIONS, "GET", f"/repos/{caller.repo}/environments/{urllib.parse.quote(name, safe='')}")
    if status == 404:
        raise gate_refusal(
            f"the Environment {name} does not exist (GitHub would create an unprotected one when the job starts)", environment=name,
        )
    if status != 200 or not isinstance(data, dict):
        raise _unreadable(status, data, f"the Environment {name}")
    rules = [r for r in (data.get("protection_rules") or []) if isinstance(r, dict)]
    reviewers = [r for r in rules if r.get("type") == "required_reviewers" and (r.get("reviewers") or [])]
    if not reviewers:
        raise gate_refusal(f"the Environment {name} has no required-reviewers rule with a reviewer", environment=name)
    if data.get("can_admins_bypass") is not False:
        raise gate_refusal(f"the Environment {name} lets repository admins bypass its protection rules", environment=name)
    info = {"environment": name, "reviewers": sum(len(r.get("reviewers") or []) for r in reviewers)}
    cache[name] = info
    return info


def read_baseline(deps: Deps, caller: Caller, ref: str) -> Dict[str, Any]:
    """The repo's reviewed classification at the production ref: {"workflows": {...}, "blob": sha, "commit": sha | ""}."""
    status, data = _perm(
        deps, caller, GATE_READ_PERMISSIONS, "GET",
        f"/repos/{caller.repo}/contents/{BASELINE_PATH}?ref={urllib.parse.quote(ref, safe='')}",
    )
    if status == 404:
        raise gate_refusal(f"{BASELINE_PATH} does not exist on {ref}, so the repo has no reviewed classification of its production jobs")
    if status != 200 or not isinstance(data, dict) or data.get("encoding") != "base64":
        raise _unreadable(status, data, f"{BASELINE_PATH} on {ref}")
    try:
        doc = json.loads(base64.b64decode(str(data.get("content") or "")).decode("utf-8"))
        workflows = doc["workflows"]
        assert isinstance(workflows, dict)
    except Exception:  # noqa: BLE001
        raise gate_refusal(f"{BASELINE_PATH} on {ref} cannot be read as a classification")
    commit = ""
    cs, cd = _perm(deps, caller, GATE_READ_PERMISSIONS, "GET", f"/repos/{caller.repo}/commits?sha={urllib.parse.quote(ref, safe='')}&path={BASELINE_PATH}&per_page=1")
    if cs == 200 and isinstance(cd, list) and cd and isinstance(cd[0], dict):
        commit = str(cd[0].get("sha") or "")
    return {"workflows": workflows, "blob": str(data.get("sha") or ""), "commit": commit}


def prove_gate(
    deps: Deps, caller: Caller, workflow_file: str, production_ref: str, inputs: Optional[Mapping[str, str]], event: str,
) -> Dict[str, Any]:
    """Raise GATE_NOT_PROVEN (or GATE_CHECK_UNAVAILABLE) unless, for this workflow and every reusable workflow it calls in this
    repo, every job the repo's baseline lists as a production job waits at a protected Environment for this call, and no job the
    baseline lets run ungated contains a write call. Returns what was proven, with the baseline's blob and commit."""
    baseline = read_baseline(deps, caller, production_ref)
    variables = VarResolver(deps, caller)
    ctx = Context(production_ref, event, inputs, variables)
    env_cache: Dict[str, Dict[str, Any]] = {}
    seen: Set[str] = set()
    proven: List[Dict[str, Any]] = []
    ungated: List[str] = []
    reads = [0]

    def walk(name: str, depth: int) -> None:
        path = f".github/workflows/{name}"
        if depth > MAX_CALL_DEPTH:
            raise gate_refusal(f"workflows call each other more than {MAX_CALL_DEPTH} levels deep at {path}")
        if name in seen:
            return
        seen.add(name)
        reads[0] += 1
        if reads[0] > MAX_WORKFLOWS_READ:
            raise gate_refusal(f"the workflow calls more than {MAX_WORKFLOWS_READ} workflow files")
        entry = baseline["workflows"].get(name)
        if not isinstance(entry, dict):
            raise gate_refusal(f"{BASELINE_PATH} does not cover {name}, so its production jobs are not classified")
        cls = entry.get("class")
        gated_jobs = [j for j in (entry.get("gated_jobs") or []) if isinstance(j, str)]
        if cls == "prod-mutating" and not gated_jobs:
            raise gate_refusal(f"{BASELINE_PATH} lists {name} as prod-mutating with no gated job (a recorded grace entry)")
        doc = read_workflow(deps, caller, path, production_ref)
        jobs = doc["jobs"]
        for job_id in gated_jobs:
            job = jobs.get(job_id)
            where = f"{path} job {job_id}"
            if not isinstance(job, dict):
                raise gate_refusal(f"{BASELINE_PATH} lists {job_id} of {name} as a production job but the workflow has no such job", job=where)
            raw = _env_expression(job)
            if raw is None:
                raise gate_refusal(f"{where} is a production job and names no Environment", job=where)
            env_name = resolve_environment(raw, ctx, where)
            info = check_environment(deps, caller, env_name, env_cache)
            proven.append({"job": where, **info})
        for job_id, job in jobs.items():
            if not isinstance(job, dict):
                continue
            where = f"{path} job {job_id}"
            uses = job.get("uses")
            if uses is not None:
                uses = str(uses)
                m = re.match(r"^\./\.github/workflows/([A-Za-z0-9_.-]+\.ya?ml)$", uses)
                if not m:
                    raise gate_refusal(f"{where} calls {uses}, which is not a workflow file of this repo the desk can read")
                walk(m.group(1), depth + 1)
                continue
            if job_id in gated_jobs:
                continue
            allowed = {
                str(x.get("step")) for x in (entry.get("ungated_write_steps") or [])
                if isinstance(x, dict) and x.get("job") == job_id and str(x.get("reason") or "").strip() and x.get("step")
            }
            writes = job_write_calls(job, allowed)  # the backstop: an ungated job may plan, read and build, not write
            if writes:
                raise gate_refusal(f"{where} runs ungated but contains a write call ({', '.join(writes)})", job=where, write_calls=writes)
            ungated.append(where)

    walk(workflow_file, 0)
    return {
        "workflow": workflow_file, "jobs": proven, "environments": sorted({p["environment"] for p in proven}),
        "baseline_blob": baseline["blob"], "baseline_commit": baseline["commit"], "ungated_jobs": len(ungated),
    }


# ---------------------------------------------------------------------------- the decision


def decide_production_run(
    deps: Deps, caller: Caller, workflow_file: str, production_ref: str, default_branch: str,
    inputs: Optional[Mapping[str, str]], event: str,
) -> Dict[str, Any]:
    """Step 2 to 4 of the order (step 1, the deny-list, is the caller's). Returns {"rule", "text", ...} or raises."""
    try:
        proof = prove_gate(deps, caller, workflow_file, production_ref, inputs, event)
        jobs_text = ", ".join(f"{p['job']} -> Environment {p['environment']}" for p in proof["jobs"]) or "no production job listed"
        return {
            "rule": RULE_GATE,
            "text": f"gate proven at call time against {BASELINE_PATH} (blob {proof['baseline_blob'][:12] or 'unknown'}, commit {proof['baseline_commit'][:12] or 'unknown'}): "
                    f"{jobs_text}; {proof['ungated_jobs']} ungated job(s) checked for write calls",
            "environments": proof["environments"],
        }
    except DeskWriteError as exc:
        if exc.code not in ("GATE_NOT_PROVEN",):
            raise  # an unreadable gate is not a reason to fall back to the mark
        gate_error = exc
    mark = _code_repos().effective_run_mark(caller.entry, default_branch)
    if mark == "io_word":
        return {"rule": RULE_MARK, "text": "run_mark io_word on the registry entry of a repo with no separate working branch", "environments": []}
    separate = bool(str(caller.entry.get("default_ref") or "")) and str(caller.entry.get("default_ref")) != default_branch
    if separate:
        raise gate_error  # a repo with a working branch (enceladus): only the gated rule applies, the mark is never honoured
    raise _fail(
        403, "RUN_MARK_OFF",
        f"{caller.repo} has no separate working branch and its registry entry has no run_mark io_word, and the gate was not proven "
        f"({gate_error.details.get('reason')}). " + RUN_MARK_TEXT,
        next_step_owner="io", reason=gate_error.details.get("reason"),
    )


def _code_repos():
    return _dw._code_repos
