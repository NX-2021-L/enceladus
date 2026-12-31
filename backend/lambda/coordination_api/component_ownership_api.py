"""component_ownership_api.py -- ownership rules on every registry write and read.

ENC-TSK-U25-0F (ENC-PLN-116 stage S1; build contract DOC-55C8B13918F7 sections 4 to 9).
The rules are in ``component_ownership`` and the storage shapes in
``component_ownership_store``; this module reads what a write needs, judges it, and
sends the one transaction. Every entry point takes the hosting ``lambda_function``
module as ``host`` (the notify_v2 pattern), so a test can patch the host's helpers.

The manifest row of each repository is the lock: a write that changes claims carries
the component row, the manifests it changes (conditioned on what was read) and the
proposal row, and is sent as one transaction. Fail closed: a registry, file list or
manifest that cannot be read refuses the write.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

from boto3.dynamodb.types import TypeSerializer

import component_ownership as rules
import component_ownership_store as store

logger = logging.getLogger()

#: A write that changes one of these runs the validator (contract section 6).
VALIDATED_FIELDS = (
    "ownership_claims", "component_class", "component_address_class", "transition_type",
    "required_transition_type", "project_id", "lifecycle_status", "status",
)
#: A PATCH naming one of these is read and judged before it is written. The repository
#: directory is here only for its warning.
JUDGED_PATCH_FIELDS = frozenset(VALIDATED_FIELDS) | {"component_repo_dir"}

COMPANION_ROUTE = "/api/v1/coordination/components/companion-list"
SCOPE_MODE_ROUTE = "/api/v1/coordination/components/scope-mode"
MAX_TRANSACT_ITEMS = 100
PAGE_SIZE = 500
MAX_PATHS = 50
SAMPLE_MAX = 50
#: Bytes of sample paths a stored review may hold, shared by its components, so that
#: the proposal row stays inside DynamoDB's 400 KB item limit.
SAMPLE_BYTES = 100_000
MAX_PROPOSAL_ITEM_BYTES = 380_000
MAX_LISTED_CONFLICTS = 200

_MANIFEST_CREATE_FIELDS = (
    "component_address", "component_repo_dir", "component_address_class", "component_class",
)


# ---------------------------------------------------------------------------
# Refusals
# ---------------------------------------------------------------------------


class Refused(Exception):
    """A write or read that is answered with an error and changes nothing."""

    def __init__(self, status: int = 400, message: str = "", *, response: Optional[Dict[str, Any]] = None,
                 **extra: Any):
        super().__init__(message)
        self.status = status
        self.ready = response
        self.extra = extra

    def response(self, host: Any) -> Dict[str, Any]:
        return self.ready or host._error(self.status, str(self), **self.extra)


class ProposalChanged(Exception):
    """The proposal row is no longer the one that was read: the caller answers 412."""


class _CompanionsChanged(Exception):
    pass


def refuse(code: str, message: str, field_name: str = "ownership_claims", **extra: Any) -> Refused:
    problem = {"code": code, "message": message, "field": field_name, **extra}
    return refuse_problems([problem])


def refuse_problems(problems: List[Dict[str, Any]]) -> Refused:
    first = problems[0]
    message = first["message"]
    if len(problems) > 1:
        message = f"{message} (and {len(problems) - 1} more; see problems)"
    return Refused(rules.problem_status(first["code"]), message, code=first["code"], problems=problems)


# ---------------------------------------------------------------------------
# Rows
# ---------------------------------------------------------------------------


def _text(value: Any) -> str:
    return str(value or "").strip()


def _lower(row: Mapping[str, Any], name: str) -> str:
    return _text(row.get(name)).lower()


def _is_proposal(row: Mapping[str, Any]) -> bool:
    return row.get("record_kind") == "proposal" or _lower(row, "lifecycle_status") == "proposed"


def _holds(row: Optional[Mapping[str, Any]]) -> bool:
    """Whether a row takes part in a manifest, the same test compile_manifest makes."""
    if row is None or store.is_ownership_row(row) or _is_proposal(row):
        return False
    return "archived" not in (_lower(row, "lifecycle_status"), _lower(row, "status"))


def _claims(row: Optional[Mapping[str, Any]]) -> List[Any]:
    raw = (row or {}).get("ownership_claims")
    if raw is None:
        return []
    return list(raw) if isinstance(raw, (list, tuple, set)) else [raw]


def _held(row: Optional[Mapping[str, Any]]) -> List[str]:
    return [str(c) for c in _claims(row)] if _holds(row) else []


def _repo_of(raw: Any) -> str:
    try:
        return rules.parse_claim(raw).repo
    except rules.ClaimError:
        return ""


def read_row(host: Any, component_id: str) -> Optional[Dict[str, Any]]:
    item = host._get_ddb().get_item(
        TableName=host.COMPONENTS_TABLE,
        Key={"component_id": {"S": component_id}},
        ConsistentRead=True,
    ).get("Item")
    return host._ddb_to_py(item) if item else None


def _component_rows(host: Any) -> List[Dict[str, Any]]:
    """Every component row: no ownership rows and no proposals."""
    return [r for r in host._scan_component_registry_claims() if not _is_proposal(r)]


# ---------------------------------------------------------------------------
# Claims, repositories and files
# ---------------------------------------------------------------------------


def read_claims(value: Any, field_name: str = "ownership_claims") -> List[Any]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise refuse("CLAIM_SYNTAX", f"{field_name} must be a list of claim strings", field_name,
                     example_fix={field_name: ["owner/repo:dir/**"]})
    return value


def known_repos(host: Any) -> Dict[str, Any]:
    try:
        return host._code_repos.load_registry(host._get_ddb(), host.PROJECTS_TABLE)
    except Exception as exc:  # noqa: BLE001 -- unknown repositories cannot be told apart
        logger.exception("code registry read failed")
        raise refuse(
            "OWNERSHIP_TREE_UNAVAILABLE",
            f"The code registry could not be read, so claims cannot be judged: {type(exc).__name__}",
        ) from exc


def _entry(registry: Mapping[str, Any], repo: str) -> Optional[Mapping[str, Any]]:
    found = registry.get(repo.lower())
    return found.get("entry") if found else None


def canonical(raw: Iterable[Any], registry: Mapping[str, Any]) -> List[str]:
    """The form to store: registry spelling, sorted. A string that does not parse is
    kept as it is, so that the validator reports it."""
    out: List[str] = []
    for item in raw:
        try:
            out.extend(rules.canonical_claims([item], registry))
        except rules.ClaimError:
            out.append(item if isinstance(item, str) else json.dumps(item, default=str))
    return sorted(out)


def transport_for(host: Any, repo: str) -> store.Transport:
    """The shared GitHub App mint, scoped by the store to this repository, contents read."""
    config = host._GitHubAppConfig(
        app_id=host.GITHUB_APP_ID,
        installation_id=host.GITHUB_INSTALLATION_ID,
        private_key_secret=host.GITHUB_PRIVATE_KEY_SECRET,
        region=host.SECRETS_REGION,
    )
    return store.github_transport(config, repo)


def _files_of(host: Any, registry: Mapping[str, Any], repo: str, commit: Optional[str] = None) -> Dict[str, Any]:
    """{commit, files} of a readable repository. An excluded one is never read."""
    entry = _entry(registry, repo)
    if not entry or entry.get("read_class") == "excluded":
        raise store.TreeUnavailable(repo, "not a readable repository of the code registry")
    name = entry.get("repo") or repo
    return store.list_tracked_files(name, commit or entry.get("default_ref"), transport_for(host, name))


# ---------------------------------------------------------------------------
# required_checks (ENC-TSK-U76): workflow files that must have passed on a pull
# request's head commit before a task of the component moves to merged-main
# ---------------------------------------------------------------------------

REQUIRED_CHECKS_MAX = 10
_WORKFLOW_PATH_RE = re.compile(r"\.github/workflows/[^/]+\.ya?ml")


def required_checks(host: Any, value: Any) -> List[str]:
    """The list to store: exact workflow files that exist, in the form claims use. An empty list clears."""
    name = "required_checks"
    if not isinstance(value, list) or any(not isinstance(v, str) for v in value):
        raise refuse("CLAIM_SYNTAX", "required_checks must be a list of 'owner/repo:path' strings", name)
    if not value:
        return []
    if len(value) > REQUIRED_CHECKS_MAX:
        raise refuse("CLAIM_SYNTAX", f"at most {REQUIRED_CHECKS_MAX} required checks", name)
    registry = known_repos(host)
    listings: Dict[str, Any] = {}
    out = set()
    for raw in value:
        try:
            claim = rules.parse_claim(canonical([raw], registry)[0])
        except rules.ClaimError as exc:
            raise refuse("CLAIM_SYNTAX", str(exc), name) from exc
        if claim.form != "file" or not _WORKFLOW_PATH_RE.fullmatch(claim.path):
            raise refuse("CLAIM_SYNTAX",
                         f"{raw!r} is not one workflow file under .github/workflows/", name)
        entry = _entry(registry, claim.repo)
        if not entry or entry.get("read_class") == "excluded":
            raise refuse("CLAIM_REPO_UNKNOWN", f"{claim.repo} is not a readable repository of the code registry", name)
        if claim.repo.lower() not in listings:
            try:
                listings[claim.repo.lower()] = _files_of(host, registry, claim.repo)
            except store.TreeUnavailable as exc:
                raise refuse("OWNERSHIP_TREE_UNAVAILABLE", str(exc), name, repo=claim.repo) from exc
        if claim.path not in listings[claim.repo.lower()]["files"]:
            raise refuse("CLAIM_PATH_NOT_FOUND", f"{claim.path} is not a file of {claim.repo}", name)
        out.add(str(claim))
    return sorted(out)


# ---------------------------------------------------------------------------
# Judging a write
# ---------------------------------------------------------------------------


@dataclass
class Judgement:
    """What the validator said about a write, with what it read to say it."""

    problems: List[Dict[str, Any]]
    warnings: List[Dict[str, Any]]
    registry: Mapping[str, Any]
    manifests: Dict[str, Dict[str, Any]]  # lower repo -> the manifest as read
    changed: Dict[str, List[str]]  # component_id -> the claims it holds after the write
    files: Dict[str, Dict[str, Any]] = field(default_factory=dict)  # repo -> {commit, files}

    def check(self) -> "Judgement":
        if self.problems:
            raise refuse_problems(self.problems)
        return self

    def after_manifests(self) -> Dict[str, Dict[str, Any]]:
        changes = [{"component_id": c, "ownership_claims": v} for c, v in self.changed.items()]
        return {repo: rules.apply_changes(m, changes) for repo, m in self.manifests.items()}

    def manifest_items(self, host: Any, now: str) -> List[Dict[str, Any]]:
        if not self.changed:
            return []
        after = self.after_manifests()
        items: List[Dict[str, Any]] = []
        for repo in sorted(after):
            items += store.manifest_transact_items(
                self.manifests[repo], after[repo], table=host.COMPONENTS_TABLE, now=now
            )
        return items


def _load_manifests(host: Any, claims: Iterable[Any], registry: Mapping[str, Any]) -> Dict[str, Dict[str, Any]]:
    ddb = host._get_ddb()
    out: Dict[str, Dict[str, Any]] = {}
    for raw in claims:
        repo = _repo_of(raw)
        if repo and repo.lower() not in out:
            spelling = (_entry(registry, repo) or {}).get("repo") or repo
            out[repo.lower()] = store.load_manifest(ddb, host.COMPONENTS_TABLE, spelling)
    return out


def judge(
    host: Any,
    after_rows: List[Dict[str, Any]],
    before_rows: List[Dict[str, Any]],
    *,
    registry: Optional[Mapping[str, Any]] = None,
    planned: Optional[Mapping[str, List[str]]] = None,
) -> Judgement:
    """Run the validator on rows as a write would leave them.

    A before row that is a proposal is not a component yet, so making it one is
    judged as a create: every claim is new, and a code component needs one.
    """
    before_by_id = {_text(r.get("component_id")): r for r in before_rows}
    changed: Dict[str, List[str]] = {}
    touched: List[str] = []
    adds = False
    for row in after_rows:
        cid = _text(row.get("component_id"))
        old, new = _held(before_by_id.get(cid)), _held(row)
        if set(old) != set(new):
            changed[cid] = new
            touched += old + new
            adds = adds or bool(set(new) - set(old))
    if registry is None:
        registry = known_repos(host) if adds else {}

    live_after = [r for r in after_rows if _holds(r) or "archived" in (_lower(r, "lifecycle_status"), _lower(r, "status"))]
    live_before = [r for r in before_rows if not _is_proposal(r)]
    manifests = _load_manifests(host, touched, registry)
    files: Dict[str, Dict[str, Any]] = {}
    for repo in rules.repos_needing_files(live_after, live_before, registry):
        try:
            files[repo] = _files_of(host, registry, repo)
        except store.TreeUnavailable as exc:
            logger.warning("ownership: %s", exc)  # left out: the validator refuses
    documentation: List[Dict[str, Any]] = []
    if any(rules.ownership_class(r) == "documentation" for r in live_after):
        documentation = host._scan_component_registry_claims()
    problems, warnings = rules.validate_rows(
        live_after, live_before, manifests, documentation, registry,
        {repo: listing["files"] for repo, listing in files.items()},
        planned,
    )
    return Judgement(problems, warnings, registry, manifests, changed, files)


# ---------------------------------------------------------------------------
# The one transaction
# ---------------------------------------------------------------------------


def transact(host: Any, build: Callable[[], Tuple[List[Dict[str, Any]], List[str], Any]]) -> Any:
    """``build`` reads, judges and returns (items, tags, result). No items: the caller
    writes its own single row. On a failed condition everything is read and judged
    once more; a second failure answers OWNERSHIP_CHANGED. Nothing is half written.

    Tags name each item: ``new:<component_id>``, ``row``, ``proposal``, ``companions``,
    ``manifest`` or ``scope_mode``.
    """
    ddb = host._get_ddb()
    for _attempt in (1, 2):
        items, tags, result = build()
        if not items:
            return result
        if len(items) > MAX_TRANSACT_ITEMS:
            raise refuse("MANIFEST_TOO_LARGE", f"one write holds at most {MAX_TRANSACT_ITEMS} items")
        try:
            ddb.transact_write_items(TransactItems=items)
            return result
        except ddb.exceptions.TransactionCanceledException as exc:
            reasons = getattr(exc, "response", {}).get("CancellationReasons") or []
            codes = [(r or {}).get("Code") for r in reasons]
            failed = [tag for tag, code in zip(tags, codes) if code == "ConditionalCheckFailed"]
            if "proposal" in failed:
                raise ProposalChanged() from exc
            taken = [tag[4:] for tag in failed if tag.startswith("new:")]
            if taken:
                raise Refused(
                    409, f"Component ID '{taken[0]}' is already taken; choose a different component_id.",
                    reason="component_id_taken", component_id=taken[0],
                ) from exc
            if "companions" in failed:
                raise _CompanionsChanged() from exc
            if not failed and "TransactionConflict" not in codes:
                raise
            logger.info("ownership write met a concurrent change (%s); judging again", failed or codes)
    raise refuse(
        "OWNERSHIP_CHANGED",
        "Ownership changed while this write was in progress; nothing was written. Re-read and retry.",
    )


def row_conditions(before: Mapping[str, Any]) -> Tuple[str, Dict[str, str], Dict[str, Any]]:
    """The row still holds what was judged."""
    serializer = TypeSerializer()
    parts = ["attribute_exists(component_id)"]
    names: Dict[str, str] = {}
    values: Dict[str, Any] = {}
    for i, name in enumerate(VALIDATED_FIELDS):
        alias = f"#g{i}"
        names[alias] = name
        if name not in before:
            parts.append(f"attribute_not_exists({alias})")
        elif before[name] is None:
            parts.append(f"attribute_type({alias}, :gnull)")
            values[":gnull"] = {"S": "NULL"}
        else:
            parts.append(f"{alias} = :g{i}")
            values[f":g{i}"] = serializer.serialize(before[name])
    return " AND ".join(parts), names, values


def conditioned(kwargs: Mapping[str, Any], before: Mapping[str, Any]) -> Dict[str, Any]:
    """``update_item`` or ``delete_item`` arguments with the row conditions added."""
    expression, names, values = row_conditions(before)
    out = dict(kwargs)
    base = out.get("ConditionExpression")
    out["ConditionExpression"] = f"({base}) AND {expression}" if base else expression
    out["ExpressionAttributeNames"] = {**(out.get("ExpressionAttributeNames") or {}), **names}
    merged = {**(out.get("ExpressionAttributeValues") or {}), **values}
    if merged:
        out["ExpressionAttributeValues"] = merged
    return out


def _as_item(kwargs: Mapping[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in kwargs.items() if k != "ReturnValues"}


def _stamp_claims(kwargs: Dict[str, Any], claims: List[str], actor: str, now: str) -> None:
    """Make an update write ``claims`` and say who changed them."""
    kwargs["UpdateExpression"] += (
        ", #oc = :oc, ownership_claims_updated_at = :oc_at, ownership_claims_updated_by = :oc_by"
    )
    kwargs["ExpressionAttributeNames"] = {**kwargs.get("ExpressionAttributeNames", {}), "#oc": "ownership_claims"}
    kwargs["ExpressionAttributeValues"] = {
        **kwargs.get("ExpressionAttributeValues", {}),
        ":oc": {"L": [{"S": c} for c in claims]},
        ":oc_at": {"S": now},
        ":oc_by": {"S": actor},
    }


def _claim_stamps(actor: str, now: str) -> Dict[str, str]:
    return {"ownership_claims_updated_at": now, "ownership_claims_updated_by": actor}


# ---------------------------------------------------------------------------
# Component writes
# ---------------------------------------------------------------------------


def create_component(
    host: Any, item: Dict[str, Any], body: Mapping[str, Any], actor: str, now: str
) -> Tuple[Dict[str, Any], List[Dict[str, Any]], bool]:
    """(row, warnings, written). Not written: no manifest changes, the caller puts it."""
    raw = read_claims(body.get("ownership_claims"))

    def build():
        registry = known_repos(host) if raw else {}
        row = dict(item)
        if "ownership_claims" in body:
            row["ownership_claims"] = canonical(raw, registry)
            if raw:
                row.update(_claim_stamps(actor, now))
        judged = judge(host, [row], [], registry=registry or None).check()
        manifests = judged.manifest_items(host, now)
        if not manifests:
            return [], [], (row, judged.warnings, False)
        put = {"Put": {
            "TableName": host.COMPONENTS_TABLE,
            "Item": host._py_to_ddb(row),
            "ConditionExpression": "attribute_not_exists(component_id)",
        }}
        tags = [f"new:{row['component_id']}"] + ["manifest"] * len(manifests)
        return [put, *manifests], tags, (row, judged.warnings, True)

    return transact(host, build)


def update_component(
    host: Any,
    component_id: str,
    patch: Mapping[str, Any],
    update_kwargs: Dict[str, Any],
    actor: str,
    now: str,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]], bool]:
    """(update_item arguments, warnings, written). ``patch`` is what the PATCH writes.
    When not written, the caller sends the arguments; they carry the row conditions."""
    raw = read_claims(patch["ownership_claims"]) if "ownership_claims" in patch else None

    def build():
        before = read_row(host, component_id)
        if before is None:
            return [], [], (update_kwargs, [], False)  # the caller's condition answers 404
        kwargs = dict(update_kwargs)
        after = {**before, **patch}
        registry = None
        if raw is not None:
            if _is_proposal(before):
                raise Refused(409, "A proposed component holds no claims; give them when it is approved.",
                              component_id=component_id)
            registry = known_repos(host) if raw else {}
            after["ownership_claims"] = canonical(raw, registry)
            if after["ownership_claims"] == _claims(before):
                after["ownership_claims"] = _claims(before)
            else:
                _stamp_claims(kwargs, after["ownership_claims"], actor, now)
        judged = judge(host, [after], [before], registry=registry or None).check()
        manifests = judged.manifest_items(host, now)
        kwargs = conditioned(kwargs, before)
        if not manifests:
            return [], [], (kwargs, judged.warnings, False)
        tags = ["row"] + ["manifest"] * len(manifests)
        return [{"Update": _as_item(kwargs)}, *manifests], tags, (kwargs, judged.warnings, True)

    return transact(host, build)


def release_component(
    host: Any, component_id: str, operation: str, kwargs: Dict[str, Any], now: str
) -> Tuple[Dict[str, Any], bool]:
    """Archive (``Update``) or delete (``Delete``) a component and release its claims
    in the same transaction. (arguments, written)."""

    def build():
        before = read_row(host, component_id)
        if before is None:
            return [], [], (kwargs, False)
        guarded = conditioned(kwargs, before)
        held = _held(before)
        if not held:
            return [], [], (guarded, False)
        registry: Mapping[str, Any] = {}
        judged = Judgement([], [], registry, _load_manifests(host, held, registry), {component_id: []})
        manifests = judged.manifest_items(host, now)
        if not manifests:
            return [], [], (guarded, False)
        tags = ["row"] + ["manifest"] * len(manifests)
        return [{operation: _as_item(guarded)}, *manifests], tags, (guarded, True)

    return transact(host, build)


def check_lifecycle(host: Any, component: Mapping[str, Any], target: str) -> Optional[Dict[str, Any]]:
    """The validator on a lifecycle_status change that keeps the claims as they are
    (advance, deprecate, restore). Returns the refusal response, or None."""
    before = dict(component)
    after = {**before, "lifecycle_status": target}
    try:
        if _is_proposal(before) and _holds(after) and _claims(after):
            raise Refused(409, "A proposed component with claims is made one by approval, not by advance.",
                          component_id=_text(before.get("component_id")))
        judge(host, [after], [before]).check()
    except Refused as refused:
        return refused.response(host)
    return None


def approve_proposed_row(
    host: Any,
    component_id: str,
    body: Mapping[str, Any],
    overrides: Mapping[str, Any],
    update_kwargs: Dict[str, Any],
    actor: str,
    now: str,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]], bool]:
    """Approval of a component row still in lifecycle_status ``proposed`` (the form
    from before the cprop- records). It is judged as a create. (arguments, warnings,
    written); a row that is not proposed is left to the caller's own condition."""

    def build():
        before = read_row(host, component_id)
        if before is None or _lower(before, "lifecycle_status") != "proposed" or before.get("record_kind") == "proposal":
            return [], [], (update_kwargs, [], False)
        raw = read_claims(body["ownership_claims"]) if "ownership_claims" in body else _claims(before)
        registry = known_repos(host) if raw else {}
        after = {**before, **overrides, "lifecycle_status": "approved"}
        kwargs = dict(update_kwargs)
        if raw:
            after["ownership_claims"] = canonical(raw, registry)
            _stamp_claims(kwargs, after["ownership_claims"], actor, now)
        judged = judge(host, [after], [before], registry=registry or None).check()
        kwargs = conditioned(kwargs, before)
        manifests = judged.manifest_items(host, now)
        if not manifests:
            return [], [], (kwargs, judged.warnings, False)
        tags = ["row"] + ["manifest"] * len(manifests)
        return [{"Update": _as_item(kwargs)}, *manifests], tags, (kwargs, judged.warnings, True)

    return transact(host, build)


# ---------------------------------------------------------------------------
# Proposals: claims of one change set
# ---------------------------------------------------------------------------


def _proposal_changes(proposal: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """[{component_id, ownership_claims}] as the validator saw them: a single proposal
    has no component yet and stands under its own ref."""
    if proposal.get("proposal_type") == "manifest":
        return [{"component_id": c["component_id"], "ownership_claims": list(c.get("ownership_claims") or [])}
                for c in proposal.get("changes") or []]
    return [{"component_id": proposal.get("component_id"),
             "ownership_claims": list(proposal.get("ownership_claims") or [])}]


def _display_ids(proposal: Mapping[str, Any]) -> Dict[str, str]:
    if proposal.get("proposal_type") == "manifest":
        return {}
    ref = _text(proposal.get("component_id"))
    return {ref: _text(proposal.get("suggested_component_id")) or ref}


def _overlaps(mine: List[Tuple[str, str]], theirs: List[Tuple[str, str]]) -> List[Dict[str, Any]]:
    """Every pair (component_id, claim) x (component_id, claim) that can match one file."""
    parsed = []
    for cid, claim in theirs:
        try:
            parsed.append((cid, claim, rules.parse_claim(claim)))
        except rules.ClaimError:
            continue
    out: List[Dict[str, Any]] = []
    for cid, claim in mine:
        try:
            left = rules.parse_claim(claim)
        except rules.ClaimError:
            continue
        for other_cid, other_claim, right in parsed:
            if rules.claims_overlap(left, right):
                out.append({"claim": claim, "component_id": cid,
                            "conflicts_with": {"component_id": other_cid, "claim": other_claim}})
    return out


def _pairs(changes: Iterable[Mapping[str, Any]], display: Mapping[str, str]) -> List[Tuple[str, str]]:
    return [(display.get(c["component_id"], c["component_id"]), claim)
            for c in changes for claim in c.get("ownership_claims") or []]


def _pending_overlaps(proposal: Mapping[str, Any], rows: Iterable[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Overlaps with the claims of other pending proposals. Approving one of the two
    makes the other fail."""
    mine = _pairs(_proposal_changes(proposal), _display_ids(proposal))
    out: List[Dict[str, Any]] = []
    for other in rows:
        ref = _text(other.get("component_id"))
        if other.get("record_kind") != "proposal" or ref == _text(proposal.get("component_id")):
            continue
        if _text(other.get("proposal_status") or "pending") != "pending":
            continue
        for found in _overlaps(mine, [(ref, claim) for _, claim in _pairs(_proposal_changes(other), {})]):
            out.append({**found, "proposal_ref": ref})
    return out[:MAX_LISTED_CONFLICTS]


def _claims_before(proposal: Mapping[str, Any], manifest: Mapping[str, Any]) -> Dict[str, List[str]]:
    """Contract section 13.2: what each ``set_claims`` component holds in the proposal's
    repository now; an empty list when it holds nothing there."""
    ids = [c["component_id"] for c in proposal.get("changes") or [] if c.get("action") == "set_claims"]
    return {cid: sorted(e["claim"] for e in manifest.get("claims") or [] if e["component_id"] == cid)
            for cid in ids}


def _build_review(
    host: Any, proposal: Mapping[str, Any], judged: Judgement, standing: List[Dict[str, Any]]
) -> Tuple[Dict[str, Any], Dict[str, List[Dict[str, str]]]]:
    """(review, base_claims): what io's screen shows, and the manifests it was taken
    against, from which the full file list is computed again on demand."""
    display = _display_ids(proposal)
    after = judged.after_manifests()
    newly: Dict[str, List[str]] = {}
    commits: Dict[str, str] = {}
    base: Dict[str, List[Dict[str, str]]] = {}
    hashes: Dict[str, str] = {}
    not_checked: List[str] = []
    files_total = released = unowned = 0
    # A manifest proposal is about one repository: claims a component keeps elsewhere
    # do not change, so their files are not counted.
    only = _text(proposal.get("repo")).lower()
    for key in sorted(judged.manifests):
        if only and key != only:
            continue
        manifest = judged.manifests[key]
        repo = manifest["repo"]
        base[repo] = list(manifest.get("claims") or [])
        hashes[repo] = manifest["manifest_hash"]
        if (_entry(judged.registry, repo) or {}).get("read_class") == "excluded":
            not_checked.append(repo)
            continue
        listing = judged.files.get(repo)
        if listing is None:
            try:
                listing = _files_of(host, judged.registry, repo)
            except store.TreeUnavailable as exc:
                raise refuse("OWNERSHIP_TREE_UNAVAILABLE", str(exc), repo=repo) from exc
        commits[repo] = listing["commit"]
        delta = rules.ownership_delta(manifest, after[key], listing["files"])
        files_total += delta["files_total"]
        released += len(delta["released"])
        unowned += len(delta["unowned"])
        for found in delta["newly_owned"]:
            newly.setdefault(display.get(found["component_id"], found["component_id"]), []).append(found["path"])

    budget = SAMPLE_BYTES // max(1, len(newly))
    newly_owned = []
    for cid in sorted(newly):
        sample: List[str] = []
        used = 0
        for path in newly[cid][:SAMPLE_MAX]:
            used += len(path.encode("utf-8")) + 4
            if sample and used > budget:
                break
            sample.append(path)
        newly_owned.append({"component_id": cid, "count": len(newly[cid]), "sample": sample})

    single = len(base) == 1
    review: Dict[str, Any] = {
        "commit": next(iter(commits.values()), None) if single else None,
        "commits": commits,
        "manifest_hash": next(iter(hashes.values()), None) if single else None,
        "repos": sorted(base),
        "files_total": files_total,
        "newly_owned_count": sum(len(v) for v in newly.values()),
        "newly_owned": newly_owned,
        "released_count": released,
        "unowned_after": unowned,
        "claims_before": _claims_before(proposal, judged.manifests[only]) if only else {},
        "conflicts": [],
        "pending_conflicts": _pending_overlaps(proposal, standing),
        "warnings": judged.warnings,
        "planned_claims": [{"component_id": w["component_id"], "claim": w["claim"]}
                           for w in judged.warnings if w["code"] == "CLAIM_PLANNED"],
        "existence": "not_checked" if not_checked else "checked",
    }
    if not_checked:
        review["existence_reason"] = (
            f"{', '.join(not_checked)}: excluded by io's rule and never read; syntax and overlap were checked"
        )
    return review, base


def _conflicts_from(pending: List[Dict[str, Any]], display: Mapping[str, str]) -> List[Dict[str, Any]]:
    return [{"claim": p.get("claim"), "component_id": display.get(p.get("component_id"), p.get("component_id")),
             "conflicts_with": p.get("conflicts_with")} for p in pending][:MAX_LISTED_CONFLICTS]


def _check_item_size(item: Mapping[str, Any]) -> None:
    if len(json.dumps(item, default=str).encode("utf-8")) > MAX_PROPOSAL_ITEM_BYTES:
        raise refuse("MANIFEST_TOO_LARGE", "the proposal is too large to store; split it", "changes")


def _named_for_caller(problems: Iterable[Mapping[str, Any]], ref: str, name: str) -> List[Dict[str, Any]]:
    """A single proposal is judged under its ref, an id its caller has not seen: say
    ``name`` instead. In a message only the ref standing as a word of its own is
    rewritten, so a claim or a path quoted there is left as it is."""
    alone = re.compile(rf"(?<![\w./:'-]){re.escape(ref)}(?![\w./:'-])")
    out: List[Dict[str, Any]] = []
    for problem in problems:
        named = {**problem, "message": alone.sub(lambda _: name, _text(problem.get("message")))}
        if named.get("component_id") == ref:
            named["component_id"] = name
        other = named.get("conflicts_with")
        if other and other.get("component_id") == ref:
            named["conflicts_with"] = {**other, "component_id": name}
        out.append(named)
    return out


def _planned(raw: Any, claims: List[str], registry: Mapping[str, Any], field_name: str) -> List[str]:
    """The claims of a proposal that may match no file yet (ENC-TSK-U28-0T, ruled by io
    2026-12-24). Each is also one of its ownership_claims."""
    planned = canonical(read_claims(raw, field_name), registry)
    unknown = [c for c in planned if c not in claims]
    if unknown:
        raise refuse("CLAIM_SYNTAX", f"'{unknown[0]}' is planned but is not one of the ownership_claims", field_name)
    return planned


def review_single(host: Any, item: Dict[str, Any], body: Mapping[str, Any]) -> Dict[str, Any]:
    """Judge a single proposal when it is made. Returns the attributes to add to it."""
    raw = read_claims(body.get("ownership_claims"))
    registry = known_repos(host) if raw else {}
    claims = canonical(raw, registry)
    planned = _planned(body.get("planned_claims"), claims, registry, "planned_claims")
    ref = item["component_id"]
    candidate = {k: v for k, v in item.items() if k not in ("record_kind", "lifecycle_status")}
    candidate["ownership_claims"] = claims
    judged = judge(host, [candidate], [], registry=registry or None, planned={ref: planned})
    refusing, pending = rules.split_proposal_problems(judged.problems, [ref])
    name = _text(item.get("suggested_component_id")) or _text(item.get("component_name")) or ref
    if refusing:
        raise refuse_problems(_named_for_caller(refusing, ref, name))
    judged.warnings = _named_for_caller(judged.warnings, ref, name)
    added: Dict[str, Any] = {"proposal_type": "component", "ownership_claims": claims}
    if planned:
        added["planned_claims"] = planned
    proposal = {**item, **added}
    review, base = _build_review(host, proposal, judged, host._scan_component_registry_claims() if claims else [])
    review["conflicts"] = _conflicts_from(pending, _display_ids(proposal))
    if len(base) == 1:
        added["repo"] = next(iter(base))
    added.update({"review": review, "base_claims": base})
    _check_item_size({**item, **added})
    return added


# ---------------------------------------------------------------------------
# Proposals: a repository manifest
# ---------------------------------------------------------------------------


def _manifest_change(host: Any, raw: Any, index: int, project_id: str) -> Dict[str, Any]:
    """One change of a manifest proposal, checked for shape and normalized."""
    where = f"changes[{index}]"
    if not isinstance(raw, Mapping):
        raise Refused(400, f"{where} must be an object", field=where)
    action = _text(raw.get("action")).lower()
    cid = _text(raw.get("component_id"))
    if action not in ("create", "set_claims"):
        raise Refused(400, f"{where}.action must be 'create' or 'set_claims'", field=f"{where}.action")
    if not cid or not host._COMPONENT_ID_RE.match(cid):
        raise Refused(400, f"{where}.component_id is required and must match ^comp-[a-z0-9][a-z0-9-]*$",
                      field=f"{where}.component_id")
    claims = read_claims(raw.get("ownership_claims"), f"{where}.ownership_claims")
    planned = read_claims(raw.get("planned_claims"), f"{where}.planned_claims")
    if action == "set_claims":
        if "ownership_claims" not in raw:
            raise Refused(400, f"{where}.ownership_claims is required", field=f"{where}.ownership_claims")
        if raw.get("required_checks") is not None:  # ENC-TSK-U84: refused, never dropped
            raise Refused(400, f"{where}.required_checks is not accepted on set_claims, which changes claims only",
                          field=f"{where}.required_checks")
        return {"action": action, "component_id": cid, "ownership_claims": claims,
                **({"planned_claims": planned} if planned else {})}

    change: Dict[str, Any] = {"action": action, "component_id": cid, "ownership_claims": claims}
    if planned:
        change["planned_claims"] = planned
    change["display_name"] = _text(raw.get("display_name") or raw.get("component_name"))
    change["project_id"] = _text(raw.get("project_id")) or project_id
    requested = _text(raw.get("requested_minimum_transition_type")
                      or raw.get("required_transition_type")).lower()
    if not change["display_name"]:
        raise Refused(400, f"{where}.display_name is required", field=f"{where}.display_name")
    if requested not in host._COMPONENT_TRANSITION_TYPES:
        raise Refused(400, f"{where}.requested_minimum_transition_type must be one of "
                      f"{sorted(host._COMPONENT_TRANSITION_TYPES)}",
                      field=f"{where}.requested_minimum_transition_type")
    change["requested_minimum_transition_type"] = requested
    change["description"] = _text(raw.get("description"))
    change["category"] = _text(raw.get("category")).lower() or "proposed"
    for name in _MANIFEST_CREATE_FIELDS:
        change[name] = _text(raw.get(name))
    for name in ("source_paths", *host._COMPONENT_CAPABILITY_FIELDS):
        value = raw.get(name)
        if value is None:
            continue
        if not isinstance(value, list) or any(not isinstance(v, str) for v in value):
            raise Refused(400, f"{where}.{name} must be a list of strings", field=f"{where}.{name}")
        change[name] = value
    if raw.get("required_checks") is not None:  # ENC-TSK-U84
        change["required_checks"] = required_checks(host, raw["required_checks"])
    return change


def _manifest_changes(host: Any, repo: str, changes: Any, project_id: str) -> List[Dict[str, Any]]:
    if not isinstance(changes, list) or not changes:
        raise Refused(400, "changes must be a non-empty list", field="changes")
    if len(changes) > rules.MAX_COMPONENT_CHANGES:
        raise refuse("MANIFEST_TOO_LARGE",
                     f"a manifest holds at most {rules.MAX_COMPONENT_CHANGES} component changes "
                     f"(got {len(changes)})", "changes")
    out = [_manifest_change(host, raw, i, project_id) for i, raw in enumerate(changes)]
    ids = [c["component_id"] for c in out]
    repeated = sorted({c for c in ids if ids.count(c) > 1})
    if repeated:
        raise Refused(400, f"component_id named twice in changes: {', '.join(repeated)}", field="changes")
    foreign = [
        {"code": "CLAIM_SYNTAX", "field": "changes", "claim": claim, "component_id": c["component_id"],
         "message": f"'{claim}' is not in {repo}: a manifest proposal claims in its own repository only"}
        for c in out for claim in c["ownership_claims"]
        if _repo_of(claim) and _repo_of(claim).lower() != repo.lower()
    ]
    if foreign:
        raise refuse_problems(foreign)
    return out


def _manifest_rows(
    host: Any, repo: str, changes: List[Dict[str, Any]], registry: Mapping[str, Any]
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """(after_rows, before_rows, standing rows) of a manifest against the live registry."""
    standing = host._scan_component_registry_claims()
    by_id = {_text(r.get("component_id")): r for r in standing}
    after_rows: List[Dict[str, Any]] = []
    before_rows: List[Dict[str, Any]] = []
    creates: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
    for index, change in enumerate(changes):
        cid = change["component_id"]
        claims = canonical(change["ownership_claims"], registry)
        change["ownership_claims"] = claims
        if change.get("planned_claims"):
            change["planned_claims"] = _planned(
                change["planned_claims"], claims, registry, f"changes[{index}].planned_claims")
        current = by_id.get(cid)
        if change["action"] == "set_claims":
            if current is None or _is_proposal(current) or not _holds(current):
                raise Refused(422, f"set_claims names '{cid}', which is not a component that can hold claims",
                              reason="component_not_found", component_id=cid)
            elsewhere = [c for c in _claims(current) if _repo_of(c).lower() != repo.lower()]
            before_rows.append(current)
            after_rows.append({**current, "ownership_claims": sorted(elsewhere + claims)})
            continue
        if current is not None:
            raise Refused(409, f"Component ID '{cid}' is already taken; choose a different component_id.",
                          reason="component_id_taken", component_id=cid)
        requested = change["requested_minimum_transition_type"]
        row: Dict[str, Any] = {
            "component_id": cid,
            "component_name": change["display_name"],
            "project_id": change["project_id"],
            "category": change["category"],
            "description": change["description"],
            "transition_type": requested,
            "required_transition_type": requested,
            "requested_minimum_transition_type": requested,
            "status": "active",
            "source_paths": change.get("source_paths") or [],
            "ownership_claims": claims,
        }
        for name in (*_MANIFEST_CREATE_FIELDS, *host._COMPONENT_CAPABILITY_FIELDS, "required_checks"):
            if change.get(name):
                row[name] = change[name]
        creates.append((change, row))
        after_rows.append(row)

    # The identity checks of a single component, against the registry as this manifest
    # would leave it, so that a component it gives claims to is not a legacy row.
    written = {r["component_id"]: r for r in after_rows}
    overlay = [written.get(_text(r.get("component_id")), r) for r in standing if not _is_proposal(r)]
    overlay += [row for _, row in creates]
    for change, row in creates:
        error, parsed = host._validate_component_hardening_fields(
            {**{k: change[k] for k in _MANIFEST_CREATE_FIELDS},
             "required_transition_type": row["required_transition_type"]},
            row["component_id"],
            require_all=True,
            has_claims=bool(row["ownership_claims"]),
            existing_rows=overlay,
        )
        if error:
            raise Refused(response=error)
        row.update(parsed)
    return after_rows, before_rows, standing


def _planned_by_id(changes: Iterable[Mapping[str, Any]]) -> Dict[str, List[str]]:
    return {c["component_id"]: c.get("planned_claims") or [] for c in changes}


def build_manifest_proposal(
    host: Any, body: Mapping[str, Any], proposal_ref: str, proposing_session: str, now: str
) -> Dict[str, Any]:
    """The proposal record of a repository manifest (ruling D1), judged as proposed."""
    repo = _text(body.get("repo"))
    project_id = _text(body.get("project_id"))
    display_name = _text(body.get("display_name"))
    for name, value in (("repo", repo), ("project_id", project_id), ("display_name", display_name)):
        if not value:
            raise Refused(400, f"{name} is required", field=name)
    registry = known_repos(host)
    entry = _entry(registry, repo)
    if not entry:
        raise refuse("CLAIM_REPO_UNKNOWN", f"{repo} is not in the code registry", "repo")
    repo = entry.get("repo") or repo
    changes = _manifest_changes(host, repo, body.get("changes"), project_id)
    after_rows, before_rows, standing = _manifest_rows(host, repo, changes, registry)
    judged = judge(host, after_rows, before_rows, registry=registry, planned=_planned_by_id(changes))
    refusing, pending = rules.split_proposal_problems(judged.problems, [c["component_id"] for c in changes])
    if refusing:
        raise refuse_problems(refusing)
    if repo.lower() not in judged.manifests:
        judged.manifests[repo.lower()] = store.load_manifest(host._get_ddb(), host.COMPONENTS_TABLE, repo)

    item: Dict[str, Any] = {
        "component_id": proposal_ref,
        "record_kind": "proposal",
        "proposal_type": "manifest",
        "proposal_status": "pending",
        "version": 1,
        "component_name": display_name,
        "project_id": project_id,
        "category": "proposed",
        "status": "active",
        "lifecycle_status": "proposed",
        "proposing_agent_session_id": proposing_session,
        "description": _text(body.get("description")),
        "repo": repo,
        "changes": changes,
        "created_at": now,
        "updated_at": now,
        "proposed_at": now,
    }
    review, base = _build_review(host, item, judged, standing)
    review["conflicts"] = _conflicts_from(pending, {})
    item.update({"review": review, "base_claims": base})
    _check_item_size(item)
    return item


def approve_manifest(
    host: Any, proposal: Mapping[str, Any], expected: int, actor: str, now: str
) -> Dict[str, Any]:
    """Apply every change of a manifest proposal or none."""
    ref = proposal["component_id"]
    repo = proposal["repo"]

    def build():
        registry = known_repos(host)
        changes = _manifest_changes(host, repo, proposal.get("changes"), _text(proposal.get("project_id")))
        after_rows, before_rows, _standing = _manifest_rows(host, repo, changes, registry)
        judged = judge(host, after_rows, before_rows, registry=registry, planned=_planned_by_id(changes)).check()
        before_by_id = {r["component_id"]: r for r in before_rows}
        items: List[Dict[str, Any]] = []
        tags: List[str] = []
        created: List[Dict[str, Any]] = []
        for change, row in zip(changes, _in_change_order(changes, after_rows)):
            cid = change["component_id"]
            if change["action"] == "create":
                component = {
                    **row, "lifecycle_status": "approved", "approved_by": actor, "approved_at": now,
                    "proposal_ref": ref, "created_at": now, "updated_at": now,
                    "proposing_agent_session_id": proposal.get("proposing_agent_session_id"),
                }
                if component["ownership_claims"]:
                    component.update(_claim_stamps(actor, now))
                created.append(component)
                items.append({"Put": {
                    "TableName": host.COMPONENTS_TABLE,
                    "Item": host._py_to_ddb(component),
                    "ConditionExpression": "attribute_not_exists(component_id)",
                }})
                tags.append(f"new:{cid}")
                continue
            kwargs: Dict[str, Any] = {
                "TableName": host.COMPONENTS_TABLE,
                "Key": {"component_id": {"S": cid}},
                "UpdateExpression": "SET updated_at = :now",
                "ExpressionAttributeValues": {":now": {"S": now}},
            }
            _stamp_claims(kwargs, row["ownership_claims"], actor, now)
            items.append({"Update": conditioned(kwargs, before_by_id[cid])})
            tags.append("row")
        items.append({"Update": {
            "TableName": host.COMPONENTS_TABLE,
            "Key": {"component_id": {"S": ref}},
            "UpdateExpression": (
                "SET proposal_status = :approved, lifecycle_status = :archived, #v = #v + :one, "
                "decided_by = :by, decided_at = :now, updated_at = :now"
            ),
            "ConditionExpression": "proposal_status = :pending AND #v = :expected",
            "ExpressionAttributeNames": {"#v": "version"},
            "ExpressionAttributeValues": {
                ":approved": {"S": "approved"}, ":pending": {"S": "pending"},
                ":archived": {"S": "archived"}, ":by": {"S": actor}, ":now": {"S": now},
                ":one": {"N": "1"}, ":expected": {"N": str(expected)},
            },
        }})
        tags.append("proposal")
        manifests = judged.manifest_items(host, now)
        items += manifests
        tags += ["manifest"] * len(manifests)
        after = judged.after_manifests().get(repo.lower()) or store.load_manifest(
            host._get_ddb(), host.COMPONENTS_TABLE, repo
        )
        answer = {
            "success": True,
            "proposal_ref": ref,
            "proposal_status": "approved",
            "repo": repo,
            "manifest_hash": after["manifest_hash"],
            "components": [{"component_id": c["component_id"], "action": c["action"]} for c in changes],
            "approved_by": actor,
            "approved_at": now,
            "version": expected + 1,
        }
        if judged.warnings:
            answer["warnings"] = judged.warnings
        return items, tags, (answer, created)

    answer, created = transact(host, build)
    for component in created:
        host._publish_component_lifecycle_event(
            "component.approved",
            {
                "event_type": "component.approved",
                "component_id": component["component_id"],
                "proposal_ref": ref,
                "project_id": component.get("project_id", ""),
                "approved_by_session_id": actor,
                "approved_at": now,
            },
        )
    return host._response(200, answer)


def _in_change_order(changes: List[Dict[str, Any]], rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    by_id = {r["component_id"]: r for r in rows}
    return [by_id[c["component_id"]] for c in changes]


def approve_single(
    host: Any,
    component: Dict[str, Any],
    proposal: Mapping[str, Any],
    proposal_update: Dict[str, Any],
    body: Mapping[str, Any],
    actor: str,
    now: str,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Mint the component of a single proposal. ``ownership_claims`` in the body
    replaces what was proposed; a proposal from before S1 has none."""
    cid = component["component_id"]
    raw = read_claims(body["ownership_claims"] if "ownership_claims" in body else proposal.get("ownership_claims"))

    def build():
        registry = known_repos(host) if raw else {}
        row = dict(component)
        row.pop("ownership_claims", None)
        if raw:
            row["ownership_claims"] = canonical(raw, registry)
            row.update(_claim_stamps(actor, now))
        judged = judge(host, [row], [], registry=registry or None,
                       planned={cid: proposal.get("planned_claims") or []}).check()
        conflict = host._validate_component_registry_claims(
            component_id=cid,
            component_address=_text(row.get("component_address")),
            component_repo_dir=_text(row.get("component_repo_dir")),
            has_claims=bool(raw),
            existing_rows=_component_rows(host),
        )
        if conflict:
            raise Refused(response=conflict)
        put = {"Put": {
            "TableName": host.COMPONENTS_TABLE,
            "Item": host._py_to_ddb(row),
            "ConditionExpression": "attribute_not_exists(component_id)",
        }}
        manifests = judged.manifest_items(host, now)
        tags = [f"new:{cid}", "proposal"] + ["manifest"] * len(manifests)
        return [put, {"Update": proposal_update}, *manifests], tags, (row, judged.warnings)

    return transact(host, build)


# ---------------------------------------------------------------------------
# Reading proposals
# ---------------------------------------------------------------------------


def proposal_fields(item: Mapping[str, Any]) -> Dict[str, Any]:
    """The S1 fields of the proposal view (contract section 9)."""
    kind = item.get("proposal_type") or "component"
    out: Dict[str, Any] = {"proposal_type": kind, "repo": item.get("repo"), "review": item.get("review")}
    if kind == "manifest":
        out["changes"] = item.get("changes") or []
    else:
        out["ownership_claims"] = item.get("ownership_claims") or []
        if item.get("planned_claims"):
            out["planned_claims"] = item["planned_claims"]
    return out


def refresh_conflicts(
    host: Any,
    proposals: List[Tuple[Mapping[str, Any], Dict[str, Any]]],
    rows: Optional[List[Dict[str, Any]]] = None,
) -> None:
    """On a read, a pending proposal's conflicts and ``claims_before`` are those with
    the manifests as they are now; its file counts stay those of the time it was made.
    ``proposals`` is [(stored row, view)]; the views are changed in place."""
    pending = [(item, view) for item, view in proposals
               if view.get("proposal_status") == "pending" and item.get("review")
               and (item.get("proposal_type") == "manifest"
                    or any(c["ownership_claims"] for c in _proposal_changes(item)))]
    if not pending:
        return
    if rows is None:
        rows = host._scan_component_registry_claims()
    ddb = host._get_ddb()
    manifests: Dict[str, Dict[str, Any]] = {}
    for item, view in pending:
        changes = _proposal_changes(item)
        display = _display_ids(item)
        replaced = {c["component_id"] for c in changes}
        found: List[Dict[str, Any]] = []
        for change in changes:
            for claim in change["ownership_claims"]:
                repo = _repo_of(claim)
                if not repo:
                    continue
                if repo.lower() not in manifests:
                    manifests[repo.lower()] = store.load_manifest(ddb, host.COMPONENTS_TABLE, repo)
                held = [(c["component_id"], c["claim"]) for c in manifests[repo.lower()]["claims"]
                        if c["component_id"] not in replaced]
                cid = change["component_id"]
                found += _overlaps([(display.get(cid, cid), claim)], held)
        view["review"] = {
            **view["review"],
            "conflicts": found[:MAX_LISTED_CONFLICTS],
            "pending_conflicts": _pending_overlaps(item, rows),
        }
        repo = _text(item.get("repo"))
        if item.get("proposal_type") == "manifest" and repo:
            if repo.lower() not in manifests:
                manifests[repo.lower()] = store.load_manifest(ddb, host.COMPONENTS_TABLE, repo)
            view["review"]["claims_before"] = _claims_before(item, manifests[repo.lower()])


def _proposal_files(host: Any, ref: str, component_id: str, cursor: str) -> Dict[str, Any]:
    """Every file a proposal would newly own, computed again from the manifests and
    the commit it was judged against."""
    proposal = host._read_component_proposal(host._get_ddb(), ref)
    if not proposal:
        return host._error(404, f"Proposal '{ref}' not found")
    try:
        offset = int(cursor) if cursor else 0
    except ValueError:
        offset = -1
    if offset < 0:
        raise Refused(400, "cursor is not one this read returned", field="cursor")
    review = proposal.get("review") or {}
    commits = review.get("commits") or {}
    base = proposal.get("base_claims") or {}
    changes = _proposal_changes(proposal)
    display = _display_ids(proposal)
    registry = known_repos(host) if commits else {}
    found: List[Dict[str, str]] = []
    for repo in sorted(commits):
        # A repository marked excluded since the proposal is no longer read.
        if (_entry(registry, repo) or {}).get("read_class") == "excluded":
            continue
        try:
            listing = _files_of(host, registry, repo, commit=commits[repo])
        except store.TreeUnavailable as exc:
            raise refuse("OWNERSHIP_TREE_UNAVAILABLE", str(exc), repo=repo) from exc
        before = {"repo": repo, "claims": base.get(repo) or [], "companions": []}
        delta = rules.ownership_delta(before, rules.apply_changes(before, changes), listing["files"])
        for entry in delta["newly_owned"]:
            cid = display.get(entry["component_id"], entry["component_id"])
            if component_id and cid != component_id:
                continue
            row = {"path": entry["path"], "component_id": cid}
            if len(commits) > 1:
                row["repo"] = repo
            found.append(row)
    end = offset + PAGE_SIZE
    return host._response(200, {
        "success": True,
        "proposal_ref": ref,
        "commit": next(iter(commits.values())) if len(commits) == 1 else None,
        "files": found[offset:end],
        "count": len(found),
        "next_cursor": str(end) if end < len(found) else None,
    })


# ---------------------------------------------------------------------------
# Ownership reads and the companion list
# ---------------------------------------------------------------------------


def ownership_read(host: Any, params: Mapping[str, Any]) -> Dict[str, Any]:
    """GET /components?kind=ownership (contract section 9)."""
    try:
        ref = _text(params.get("proposal_ref"))
        if ref:
            return _proposal_files(host, ref, _text(params.get("component_id")), _text(params.get("cursor")))
        repo = _text(params.get("repo"))
        if not repo:
            raise Refused(400, "repo or proposal_ref is required with kind=ownership", field="repo")
        paths = None
        if params.get("paths") not in (None, ""):
            try:
                paths = json.loads(params["paths"])
            except (TypeError, ValueError):
                paths = None
            if not isinstance(paths, list) or any(not isinstance(p, str) for p in paths):
                raise Refused(400, "paths must be a JSON array of strings", field="paths")
            if len(paths) > MAX_PATHS:
                raise Refused(400, f"paths holds at most {MAX_PATHS} entries", field="paths")

        ddb = host._get_ddb()
        item = ddb.get_item(
            TableName=host.COMPONENTS_TABLE,
            Key={"component_id": {"S": rules.manifest_key(repo)}},
            ConsistentRead=True,
        ).get("Item")
        manifest = host._ddb_to_py(item) if item else None
        answer: Dict[str, Any] = {
            "success": True,
            "repo": manifest["repo"] if manifest else repo,
            "manifest_hash": manifest["manifest_hash"] if manifest else None,
            "scope_mode": store.load_scope_mode(ddb, host.COMPONENTS_TABLE, repo),
        }
        if paths is not None:
            answer["owners"] = rules.owners_of(manifest or {"claims": [], "companions": []}, paths)
        else:
            entries = store.load_companions(ddb, host.COMPONENTS_TABLE, repo)["entries"] if manifest else []
            answer.update({
                "compiled_at": manifest.get("compiled_at") if manifest else None,
                "claims": list(manifest.get("claims") or []) if manifest else [],
                "companions": [{"path": e.get("path"), "rule": e.get("rule")} for e in entries],
            })
        return host._response(200, answer)
    except Refused as refused:
        return refused.response(host)
    except Exception as exc:
        logger.exception("ownership read failed")
        return host._error(500, f"Failed to read ownership: {exc}")


def scope_settings_read(host: Any) -> Dict[str, Any]:
    """GET /components?kind=scope (ENC-TSK-U28-0G): what io's switch card shows. The row for
    checks without a repository, then every repository of the code registry, and any stored
    row whose repository has left it, each with the versions a write has to name."""
    try:
        registry = known_repos(host)
        stored = store.load_scope_settings(host._get_ddb(), host.COMPONENTS_TABLE)
        names = {key: held["repo"] for key, held in stored.items()}
        names.update({key: (found.get("entry") or {}).get("repo") or key for key, found in registry.items()})
        names.pop(store.SCOPE_MODE_ALL, None)
        repos = []
        for key in [store.SCOPE_MODE_ALL, *sorted(names)]:
            held = {**store.scope_mode_of(None), **stored.get(key, {})}
            repos.append({
                "repo": names.get(key, key), "mode": held["mode"], "stage": held["stage"],
                "version": held["version"], "updated_at": held.get("updated_at"),
                **{field: held[field] for field in ("exempt_tasks", "exempt_until") if field in held},
                "companions": [{"path": e.get("path"), "rule": e.get("rule")} for e in held.get("companions", [])],
                "companions_version": held.get("companions_version", 0),
            })
        return host._response(200, {"success": True, "repos": repos, "count": len(repos)})
    except Refused as refused:
        return refused.response(host)
    except Exception as exc:
        logger.exception("scope settings read failed")
        return host._error(500, f"Failed to read the scope settings: {exc}")


def write_companion_list(host: Any, event: Dict[str, Any], claims: Dict[str, Any]) -> Dict[str, Any]:
    """PATCH /components/companion-list: io replaces one repository's list, and the
    manifest is compiled again in the same transaction."""
    denied = host._require_component_decider(claims)
    if denied:
        return denied
    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return host._error(400, "Invalid JSON body")
    if not isinstance(body, dict):
        return host._error(400, "Invalid JSON body")
    repo = _text(body.get("repo"))
    if not repo:
        return host._error(400, "repo is required", field="repo")
    expected, error = host._proposal_expected_version(event, body)
    if error:
        return error
    actor = host._resolve_decider_identity(claims)
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

    def stale(current: Mapping[str, Any]) -> Refused:
        return Refused(412, "The companion list changed; re-read it and retry.",
                       reason="companion_list_changed", expected_version=expected,
                       version=current.get("version"))

    try:
        entry = _entry(known_repos(host), repo)
        if not entry:
            raise refuse("CLAIM_REPO_UNKNOWN", f"{repo} is not in the code registry", "repo")
        name = entry.get("repo") or repo
        ddb = host._get_ddb()

        def build():
            current = store.load_companions(ddb, host.COMPONENTS_TABLE, name)
            if current["version"] != expected:
                raise stale(current)
            try:
                items = store.companion_transact_items(
                    current, body.get("entries"), actor, now, table=host.COMPONENTS_TABLE
                )
            except store.CompanionError as exc:
                raise refuse_problems(exc.problems) from exc
            manifest = store.load_manifest(ddb, host.COMPONENTS_TABLE, name)
            answer = {"success": True, "repo": name, "version": current["version"],
                      "entries": current["entries"], "manifest_hash": manifest["manifest_hash"]}
            if not items:
                return [], [], answer
            clean = rules.validate_companion_entries(body.get("entries"))[0]
            after = rules.with_companions(manifest, clean)
            manifests = store.manifest_transact_items(manifest, after, table=host.COMPONENTS_TABLE, now=now)
            stored = host._ddb_to_py(items[0]["Put"]["Item"])
            answer.update({"version": int(stored["version"]), "entries": stored["entries"],
                           "manifest_hash": after["manifest_hash"]})
            return items + manifests, ["companions"] + ["manifest"] * len(manifests), answer

        return host._response(200, transact(host, build))
    except _CompanionsChanged:
        return stale(store.load_companions(host._get_ddb(), host.COMPONENTS_TABLE, repo)).response(host)
    except Refused as refused:
        return refused.response(host)
    except Exception as exc:
        logger.exception("companion list write failed")
        return host._error(500, f"Failed to write the companion list: {exc}")


def _tasks_in_work(host: Any, repo: str) -> List[str]:
    """The tasks a repository that starts to refuse lets finish. Without the list the switch is
    not made: it would refuse work that began under the old rule (R5.2)."""
    try:
        return store.tasks_in_work(host._get_ddb(), host.TRACKER_TABLE)
    except Exception as exc:
        logger.warning("[SCOPE] error=tasks in work unreadable for %s: %s", repo, type(exc).__name__)
        raise Refused(503, "The tasks now in work could not be listed, so the scope mode was not changed. Try again.",
                      reason="tasks_in_work_unreadable") from exc


def write_scope_mode(host: Any, event: Dict[str, Any], claims: Dict[str, Any]) -> Dict[str, Any]:
    """PATCH /components/scope-mode (ENC-TSK-U27-0H/0K; contract DOC-BAB9E188BDBD section 6):
    io sets the mode and stage of one repository, or of ``*``, the checks without one.

    The same human-principal guard as component approval (R4.10); no agent action exists.
    A repository that starts to refuse lets the tasks then in work finish without refusal,
    for at most 14 days (R5.2, ENC-TSK-U28-0E).
    """
    denied = host._require_component_decider(claims)
    if denied:
        return denied
    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return host._error(400, "Invalid JSON body")
    if not isinstance(body, dict):
        return host._error(400, "Invalid JSON body")
    repo = _text(body.get("repo"))
    if not repo:
        return host._error(400, "repo is required", field="repo")
    mode, stage = body.get("mode"), body.get("stage")
    for name, value, allowed in (("mode", mode, store.SCOPE_MODES), ("stage", stage, store.SCOPE_STAGES)):
        if value not in allowed:
            return host._error(400, f"{name} must be one of {', '.join(allowed)}", field=name,
                               code="SCOPE_MODE_INVALID", allowed_values=list(allowed))
    expected, error = host._proposal_expected_version(event, body)
    if error:
        return error
    actor = host._resolve_decider_identity(claims)
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

    try:
        name = store.SCOPE_MODE_ALL
        if repo != store.SCOPE_MODE_ALL:
            entry = _entry(known_repos(host), repo)
            if not entry:
                raise refuse("CLAIM_REPO_UNKNOWN", f"{repo} is not in the code registry", "repo")
            name = entry.get("repo") or repo
        ddb = host._get_ddb()

        def build():
            current = store.read_scope_mode(ddb, host.COMPONENTS_TABLE, name)
            current["repo"] = name
            if current["version"] != expected:
                raise Refused(412, "The scope mode changed; re-read it and retry.",
                              reason="scope_mode_changed", expected_version=expected,
                              version=current["version"])
            in_work = _tasks_in_work(host, name) if store.starts_to_refuse(current, mode) else None
            items = store.scope_mode_transact_items(current, mode, stage, actor, now,
                                                    table=host.COMPONENTS_TABLE, in_work=in_work)
            stored = host._ddb_to_py(items[0]["Put"]["Item"]) if items else current
            answer = {"success": True, "repo": name, **store.scope_mode_of(stored), "mode": mode, "stage": stage,
                      "updated_at": stored.get("updated_at"), "updated_by": stored.get("updated_by")}
            return items, ["scope_mode"] * len(items), answer

        result = transact(host, build)
        logger.info("[SCOPE] mode write repo=%s mode=%s stage=%s version=%s by=%s exempt=%s until=%s",
                    name, mode, stage, result["version"], actor,
                    result.get("exempt_tasks", "-"), result.get("exempt_until", "-"))
        return host._response(200, result)
    except Refused as refused:
        return refused.response(host)
    except Exception as exc:
        logger.exception("scope mode write failed")
        return host._error(500, f"Failed to write the scope mode: {exc}")
