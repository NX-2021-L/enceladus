"""component_ownership.py -- the rules of path ownership (ENC-PLN-116 stage S1).

ENC-TSK-U25-0A to 0D. Requirement: BRD DOC-1CF837073748 sections 5.1, 5.2, 5.4 and 11.1.
Shared names, shapes and codes: build contract DOC-55C8B13918F7.

This module is PURE: no AWS import, no network, no environment read, nothing local to
coordination_api. Stage S3 vendors the same file into the checkout service through
``.build_extras``, and the scope verdict must be a pure function of the manifest hash.

A claim is ``owner/repo:pattern`` in three forms::

    tree  owner/repo:dir/**    every file under dir at any depth ( owner/repo:** at the root)
    dir   owner/repo:dir/*     only the files directly in dir     ( owner/repo:*  at the root)
    file  owner/repo:path/file one file

Inputs are STORED registry rows as plain dicts. Do not pass the v3-compat read view:
it rewrites ``no_code`` to ``documentation``, and the two are classed differently here.

Shapes the contract leaves open
-------------------------------
``known_repos``    the mapping ``code_repos.load_registry`` returns (lowered repo ->
                   {"project_id", "entry"}), a mapping repo -> entry, or a plain
                   iterable of names (all treated as readable).
``files_by_repo``  {repo: iterable of tracked paths}. A readable repo that is missing or
                   None is unavailable (fail closed). An excluded repo needs no entry.
``manifests``      {repo: manifest} or an iterable of manifests, one for every known
                   repo that a new claim names.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Set, Tuple, Union

__all__ = [
    "MANIFEST_KEY_PREFIX",
    "COMPANION_KEY_PREFIX",
    "MANIFEST_RECORD_KIND",
    "COMPANION_RECORD_KIND",
    "MAX_COMPONENT_CHANGES",
    "PROBLEM_STATUS",
    "REFUSE_UNVERIFIED_CLAIMS",
    "EXCLUDED",
    "Claim",
    "ClaimError",
    "parse_claim",
    "canonical_claims",
    "claims_overlap",
    "claim_matches",
    "ownership_class",
    "manifest_key",
    "companion_key",
    "manifest_hash",
    "compile_manifest",
    "apply_changes",
    "with_companions",
    "owners_of",
    "ownership_delta",
    "repos_needing_files",
    "validate_rows",
    "split_proposal_problems",
    "problem_status",
    "validate_companion_entries",
    "EXEMPT_DAYS",
    "WORK_STATUSES",
    "exemption_end",
    "exempt_until",
]

MANIFEST_KEY_PREFIX = "ownership-manifest#"
COMPANION_KEY_PREFIX = "ownership-companions#"
MANIFEST_RECORD_KIND = "ownership_manifest"
COMPANION_RECORD_KIND = "companion_list"

#: One transaction holds at most this many component changes (contract section 5).
MAX_COMPONENT_CHANGES = 95

#: In the order of contract section 6. ``validate_rows`` sorts its problems by it,
#: so the body's ``code`` (the first problem's) is deterministic.
PROBLEM_STATUS: Mapping[str, int] = {
    "CLAIM_SYNTAX": 400,
    "CLAIM_REPO_UNKNOWN": 422,
    "CLAIM_SELF_OVERLAP": 422,
    "CLAIM_OVERLAP": 409,
    "CLAIM_PATH_NOT_FOUND": 422,
    "CLAIMS_REQUIRED": 422,
    "DOCUMENTATION_CLAIM": 422,
    "DOCUMENTATION_DUPLICATE": 409,
    "OWNERSHIP_TREE_UNAVAILABLE": 503,
    "OWNERSHIP_CHANGED": 409,
    "MANIFEST_TOO_LARGE": 422,
    "COMPONENT_DECIDER_REQUIRED": 403,
}
_PROBLEM_ORDER = {code: i for i, code in enumerate(PROBLEM_STATUS)}

#: A repo marked excluded is never read (ruling D5), so existence of its claims cannot be
#: checked. False: warn and accept. True: refuse such a claim. io ruled "Accept and mark"
#: on 2026-12-23 (contract section 13.3); a later ruling changes this one line.
REFUSE_UNVERIFIED_CLAIMS = False

#: Optional ``files_by_repo`` value for a repo that must not be read.
EXCLUDED = "excluded"

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


class ClaimError(ValueError):
    """A string is not a claim. ``code`` is stable."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class Claim:
    """One parsed claim. ``path`` is the directory for tree and dir ('' at the root),
    the file path for file. ``repo`` keeps the spelling it was given."""

    repo: str
    path: str
    form: str  # "tree" | "dir" | "file"

    def __str__(self) -> str:
        if self.form == "file":
            return f"{self.repo}:{self.path}"
        star = "**" if self.form == "tree" else "*"
        return f"{self.repo}:{self.path}/{star}" if self.path else f"{self.repo}:{star}"

    @property
    def key(self) -> Tuple[str, str, str]:
        """Identity: repositories compare without case, paths with case."""
        return (self.repo.lower(), self.path, self.form)


ClaimLike = Union[Claim, str]


def _path_problem(path: str) -> str:
    """Why ``path`` is not a plain repository-relative path, or ''."""
    if not path:
        return "the path is empty"
    if "\\" in path:
        return "a backslash is not allowed"
    if path.startswith("/") or path.endswith("/"):
        return "a leading or trailing slash is not allowed"
    for segment in path.split("/"):
        if segment == "":
            return "an empty segment is not allowed"
        if segment in (".", ".."):
            return "a '.' or '..' segment is not allowed"
    if "*" in path:
        return "the only wildcard is a final '/*' or '/**' (or a bare '*' or '**' at the root)"
    return ""


def parse_claim(raw: Any) -> Claim:
    """Parse ``owner/repo:pattern``. Raises ClaimError('CLAIM_SYNTAX', ...)."""

    def refuse(why: str) -> ClaimError:
        return ClaimError("CLAIM_SYNTAX", f"claim {raw!r} is not valid: {why}")

    if not isinstance(raw, str):
        raise refuse("a claim is a string 'owner/repo:pattern'")
    repo, sep, pattern = raw.partition(":")
    if not sep or not _REPO_RE.fullmatch(repo) or any(p in (".", "..") for p in repo.split("/")):
        raise refuse("the repository ('owner/repo:') is missing or malformed")

    if pattern == "**":
        return Claim(repo, "", "tree")
    if pattern == "*":
        return Claim(repo, "", "dir")
    if pattern.endswith("/**"):
        path, form = pattern[:-3], "tree"
    elif pattern.endswith("/*"):
        path, form = pattern[:-2], "dir"
    else:
        path, form = pattern, "file"

    why = _path_problem(path)
    if why:
        raise refuse(why)
    return Claim(repo, path, form)


def _as_claim(value: ClaimLike) -> Claim:
    return value if isinstance(value, Claim) else parse_claim(value)


def _parent(path: str) -> str:
    return path.rpartition("/")[0]


def _under(path: str, directory: str) -> bool:
    """``path`` is strictly below ``directory`` ('' is the root)."""
    return not directory or path.startswith(directory + "/")


def claim_matches(claim: ClaimLike, path: str) -> bool:
    """Whether a repository-relative file path is matched. The repository is the claim's."""
    c = _as_claim(claim)
    if c.form == "file":
        return path == c.path
    if c.form == "dir":
        return _parent(path) == c.path
    return _under(path, c.path)


def claims_overlap(a: ClaimLike, b: ClaimLike) -> bool:
    """Whether some possible path matches both. Decided from the strings alone."""
    x, y = _as_claim(a), _as_claim(b)
    if x.repo.lower() != y.repo.lower():
        return False
    if x.form == "file":
        return claim_matches(y, x.path)
    if y.form == "file":
        return claim_matches(x, y.path)
    if x.form == "dir" and y.form == "dir":
        return x.path == y.path
    if x.form == "tree" and y.form == "tree":
        return x.path == y.path or _under(x.path, y.path) or _under(y.path, x.path)
    tree, direct = (x, y) if x.form == "tree" else (y, x)
    # The files directly in direct.path are under the tree only when direct.path is
    # the tree's directory or lies below it.
    return direct.path == tree.path or _under(direct.path, tree.path)


# ---------------------------------------------------------------------------
# Rows
# ---------------------------------------------------------------------------


def _text(value: Any) -> str:
    return str(value).strip() if value is not None else ""


def _lower(row: Mapping[str, Any], field: str) -> str:
    return _text(row.get(field)).lower()


def ownership_class(row: Mapping[str, Any]) -> str:
    """'code', 'external' or 'documentation' (contract section 6, BRD R3.3)."""
    raw = _lower(row, "required_transition_type") or _lower(row, "transition_type")
    if raw == "documentation":
        return "documentation"
    if raw == "external_deploy":
        return "external"
    if raw == "no_code" and _lower(row, "component_class") == "meta":
        return "documentation"
    return "code"


def _is_ownership_kind(row: Mapping[str, Any]) -> bool:
    return row.get("record_kind") in (MANIFEST_RECORD_KIND, COMPANION_RECORD_KIND)


def _is_released(row: Mapping[str, Any]) -> bool:
    """An archived component holds no claims (contract section 5)."""
    return "archived" in (_lower(row, "lifecycle_status"), _lower(row, "status"))


def _is_proposal(row: Mapping[str, Any]) -> bool:
    return row.get("record_kind") == "proposal" or _lower(row, "lifecycle_status") == "proposed"


def _holds_claims(row: Mapping[str, Any]) -> bool:
    """Whether a STORED row takes part in a manifest. A proposal owns nothing."""
    return not (_is_ownership_kind(row) or _is_proposal(row) or _is_released(row))


def _counts_as_live(row: Mapping[str, Any]) -> bool:
    """For the one-documentation-component rule."""
    return not (_is_released(row) or "deprecated" in (_lower(row, "lifecycle_status"), _lower(row, "status")))


def _raw_claims(row: Optional[Mapping[str, Any]]) -> List[Any]:
    if not row:
        return []
    raw = row.get("ownership_claims")
    if raw is None:
        return []
    if isinstance(raw, (list, tuple, set)):
        return list(raw)
    return [raw]


# ---------------------------------------------------------------------------
# Repositories
# ---------------------------------------------------------------------------


def _repo_table(known_repos: Any) -> Dict[str, Tuple[str, str]]:
    """lowered name -> (registry spelling, read_class)."""
    table: Dict[str, Tuple[str, str]] = {}
    if isinstance(known_repos, Mapping):
        for name, value in known_repos.items():
            entry = value.get("entry", value) if isinstance(value, Mapping) else {}
            spelling = _text(entry.get("repo")) or str(name)
            table[spelling.lower()] = (spelling, _text(entry.get("read_class")) or "readable")
    else:
        for name in known_repos or ():
            table[str(name).lower()] = (str(name), "readable")
    return table


def canonical_claims(raw_claims: Iterable[Any], known_repos: Any = None) -> List[str]:
    """Canonical strings, sorted, with the registry's spelling of each repository.
    This is the form to store. Raises ClaimError."""
    table = _repo_table(known_repos) if known_repos is not None else {}
    out = []
    for raw in raw_claims or ():
        claim = parse_claim(raw)
        spelling = table.get(claim.repo.lower(), (claim.repo, ""))[0]
        out.append(str(Claim(spelling, claim.path, claim.form)))
    return sorted(out)


# ---------------------------------------------------------------------------
# Manifest
# ---------------------------------------------------------------------------


def manifest_key(repo: str) -> str:
    return MANIFEST_KEY_PREFIX + repo.lower()


def companion_key(repo: str) -> str:
    return COMPANION_KEY_PREFIX + repo.lower()


def manifest_hash(repo: str, claims: Iterable[Mapping[str, str]], companions: Iterable[str]) -> str:
    """sha256 of the canonical JSON of the repository, its claims and its companions.
    The order of the inputs does not matter; ``compiled_at`` is not part of it."""
    body = {
        "v": 1,
        "repo": repo.lower(),
        "claims": sorted([c["claim"], c["component_id"]] for c in claims),
        "companions": sorted(set(companions)),
    }
    text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _companion_paths(companions: Any) -> List[str]:
    """Accept a companion row, a list of entries, or a list of paths."""
    if not companions:
        return []
    if isinstance(companions, Mapping):
        companions = companions.get("entries") or []
    return sorted({c["path"] if isinstance(c, Mapping) else str(c) for c in companions})


def _build_manifest(repo: str, pairs: Iterable[Tuple[str, str]], companions: Iterable[str]) -> Dict[str, Any]:
    claims = [{"claim": claim, "component_id": cid} for claim, cid in sorted(set(pairs))]
    paths = sorted(set(companions))
    return {
        "component_id": manifest_key(repo),
        "record_kind": MANIFEST_RECORD_KIND,
        "repo": repo,
        "claims": claims,
        "companions": paths,
        "manifest_hash": manifest_hash(repo, claims, paths),
    }


def compile_manifest(repo: str, rows: Iterable[Mapping[str, Any]], companions: Any = None) -> Dict[str, Any]:
    """The manifest of one repository from component rows, without ``compiled_at``.

    Proposal, archived and ownership rows contribute nothing. A stored claim that does
    not parse raises ClaimError: a manifest that silently dropped it would fail open.
    """
    wanted = repo.lower()
    pairs: List[Tuple[str, str]] = []
    for row in rows:
        if not _holds_claims(row):
            continue
        for raw in _raw_claims(row):
            if parse_claim(raw).repo.lower() == wanted:
                pairs.append((raw, _text(row.get("component_id"))))
    return _build_manifest(repo, pairs, _companion_paths(companions))


def apply_changes(manifest: Mapping[str, Any], changes: Iterable[Mapping[str, Any]]) -> Dict[str, Any]:
    """The manifest after the named components' claims in this repository are replaced.

    Each change is a map with ``component_id`` and ``ownership_claims`` (a manifest
    proposal's ``changes`` fit as they are). Claims on other repositories are ignored.
    ``[]`` releases; a change without the key leaves that component alone.
    """
    repo = manifest["repo"]
    replaced: Dict[str, List[str]] = {}
    for change in changes:
        if "ownership_claims" in change:
            replaced[_text(change.get("component_id"))] = _raw_claims(change)
    pairs = [(c["claim"], c["component_id"]) for c in manifest.get("claims") or []
             if c["component_id"] not in replaced]
    for cid, claims in replaced.items():
        pairs.extend((raw, cid) for raw in claims if parse_claim(raw).repo.lower() == repo.lower())
    return _build_manifest(repo, pairs, manifest.get("companions") or [])


def with_companions(manifest: Mapping[str, Any], companions: Any) -> Dict[str, Any]:
    """The same claims with a new companion list, and the hash that goes with it."""
    pairs = [(c["claim"], c["component_id"]) for c in manifest.get("claims") or []]
    return _build_manifest(manifest["repo"], pairs, _companion_paths(companions))


class _Index:
    """Owner lookup by path, in the depth of the path, not the number of claims."""

    def __init__(self, claims: Iterable[Mapping[str, str]]):
        self.by_form: Dict[str, Dict[str, Tuple[str, str]]] = {"file": {}, "dir": {}, "tree": {}}
        # Sorted, so that damaged data with two owners still answers the same way twice.
        for item in sorted(claims, key=lambda c: (c["claim"], c["component_id"])):
            claim = parse_claim(item["claim"])
            self.by_form[claim.form].setdefault(claim.path, (item["claim"], item["component_id"]))

    def lookup(self, path: str) -> Tuple[Optional[str], Optional[str]]:
        """(claim, component_id) or (None, None)."""
        hit = self.by_form["file"].get(path) or self.by_form["dir"].get(_parent(path))
        directory = _parent(path)
        while not hit:
            hit = self.by_form["tree"].get(directory)
            if not directory:
                break
            directory = _parent(directory)
        return hit or (None, None)


def owners_of(manifest: Mapping[str, Any], paths: Iterable[str]) -> List[Dict[str, Any]]:
    """[{path, component_id, claim, companion}], in the order of ``paths``."""
    index = _Index(manifest.get("claims") or [])
    companions = set(manifest.get("companions") or [])
    out = []
    for path in paths:
        claim, cid = index.lookup(path)
        out.append({"path": path, "component_id": cid, "claim": claim, "companion": path in companions})
    return out


def ownership_delta(before: Mapping[str, Any], after: Mapping[str, Any], files: Iterable[str]) -> Dict[str, Any]:
    """What a change of manifest does to the tracked files of one repository.

    ``newly_owned``: [{path, component_id}] for each file with a new owner (the new one),
    whether it had none or moved. ``released``: [{path, component_id}] for each file whose
    previous owner lost it (the previous one). A moved file is in both. ``unowned``: the
    paths with no owner afterwards.
    """
    old, new = _Index(before.get("claims") or []), _Index(after.get("claims") or [])
    newly: List[Dict[str, str]] = []
    released: List[Dict[str, str]] = []
    unowned: List[str] = []
    paths = sorted(set(files))
    for path in paths:
        was, now = old.lookup(path)[1], new.lookup(path)[1]
        if now is None:
            unowned.append(path)
        if was != now:
            if now is not None:
                newly.append({"path": path, "component_id": now})
            if was is not None:
                released.append({"path": path, "component_id": was})
    return {"files_total": len(paths), "newly_owned": newly, "released": released, "unowned": unowned}


# ---------------------------------------------------------------------------
# Validator (R2.2)
# ---------------------------------------------------------------------------


@dataclass
class _Write:
    """One row of a write, with what the write adds to it."""

    row: Mapping[str, Any]
    before: Optional[Mapping[str, Any]]
    cid: str
    claims: List[Tuple[str, Claim, bool]]  # (stored string, parsed, is new in this write)


def _before_keys(before: Optional[Mapping[str, Any]]) -> Tuple[Set[Tuple[str, str, str]], Set[str]]:
    """The claims a row held before the write. An archived row held none."""
    keys: Set[Tuple[str, str, str]] = set()
    raws: Set[str] = set()
    if before is None or _is_released(before):
        return keys, raws
    for raw in _raw_claims(before):
        raws.add(str(raw))
        try:
            keys.add(parse_claim(raw).key)
        except ClaimError:
            pass
    return keys, raws


def _problem(code: str, message: str, field: str = "ownership_claims", **extra: Any) -> Dict[str, Any]:
    problem: Dict[str, Any] = {"code": code, "message": message, "field": field}
    problem.update({k: v for k, v in extra.items() if v is not None})
    return problem


def _read_writes(
    after_rows: Iterable[Mapping[str, Any]], before_rows: Iterable[Mapping[str, Any]]
) -> Tuple[List[_Write], List[Dict[str, Any]]]:
    before_by_id = {_text(r.get("component_id")): r for r in before_rows or () if r}
    writes: List[_Write] = []
    problems: List[Dict[str, Any]] = []
    for row in after_rows:
        if _is_ownership_kind(row):
            continue
        cid = _text(row.get("component_id"))
        before = before_by_id.get(cid)
        write = _Write(row, before, cid, [])
        writes.append(write)
        if _is_released(row):
            continue  # archiving releases every claim; nothing to check
        old_keys, old_raws = _before_keys(before)
        stored = row.get("ownership_claims")
        if stored is not None and not isinstance(stored, (list, tuple, set)):
            problems.append(_problem(
                "CLAIM_SYNTAX", "ownership_claims must be a list of claim strings", component_id=cid,
                example_fix={"ownership_claims": ["owner/repo:dir/**"]},
            ))
            continue
        for raw in _raw_claims(row):
            try:
                claim = parse_claim(raw)
            except ClaimError as exc:
                if str(raw) not in old_raws:
                    problems.append(_problem(exc.code, exc.message, claim=str(raw), component_id=cid))
                continue
            write.claims.append((raw, claim, claim.key not in old_keys))
    return writes, problems


def repos_needing_files(
    after_rows: Iterable[Mapping[str, Any]], before_rows: Iterable[Mapping[str, Any]], known_repos: Any
) -> List[str]:
    """The readable repositories whose file list ``validate_rows`` will need: those a
    claim new in this write names. A write that adds no claim needs none."""
    table = _repo_table(known_repos)
    needed = set()
    for write in _read_writes(after_rows, before_rows)[0]:
        for _, claim, is_new in write.claims:
            spelling, read_class = table.get(claim.repo.lower(), ("", ""))
            if is_new and spelling and read_class != "excluded":
                needed.add(spelling)
    return sorted(needed)


def _overlap_problem(cid: str, claim: str, other_cid: str, other_claim: str) -> Dict[str, Any]:
    if cid == other_cid:
        return _problem(
            "CLAIM_SELF_OVERLAP",
            f"'{claim}' and '{other_claim}' of {cid} match the same file; a file has exactly one claim",
            claim=claim, component_id=cid,
            conflicts_with={"component_id": other_cid, "claim": other_claim},
            example_fix={"remove_claim": claim},
        )
    return _problem(
        "CLAIM_OVERLAP",
        f"'{claim}' of {cid} overlaps '{other_claim}' held by {other_cid}",
        claim=claim, component_id=cid,
        conflicts_with={"component_id": other_cid, "claim": other_claim},
        example_fix={"remove_claim": claim},
    )


def _overlap_problems(writes: List[_Write], manifests: Any, table: Mapping[str, Any]) -> List[Dict[str, Any]]:
    values = manifests.values() if isinstance(manifests, Mapping) else (manifests or ())
    by_repo = {str(m["repo"]).lower(): m for m in values}
    written = {w.cid for w in writes}
    problems: List[Dict[str, Any]] = []
    flat: List[Tuple[str, str, Claim, bool]] = [
        (w.cid, raw, claim, is_new) for w in writes for raw, claim, is_new in w.claims
    ]

    # Inside the write. A pair of claims both held before is not this write's doing.
    for i, (cid, raw, claim, is_new) in enumerate(flat):
        for other_cid, other_raw, other, other_new in flat[i + 1:]:
            if (is_new or other_new) and claims_overlap(claim, other):
                if other_new and not is_new:
                    problems.append(_overlap_problem(other_cid, other_raw, cid, raw))
                else:
                    problems.append(_overlap_problem(cid, raw, other_cid, other_raw))

    # Against the components this write does not touch.
    world: Dict[str, List[Tuple[str, str, Claim]]] = {}
    for cid, raw, claim, is_new in flat:
        repo = claim.repo.lower()
        if not is_new or repo not in table:
            continue
        if repo not in world:
            if repo not in by_repo:
                # A caller error, and never a reason to let a claim through unchecked.
                raise ValueError(f"no manifest was given for {claim.repo}")
            world[repo] = [
                (c["component_id"], c["claim"], parse_claim(c["claim"]))
                for c in by_repo[repo].get("claims") or []
                if c["component_id"] not in written
            ]
        for other_cid, other_raw, other in world[repo]:
            if claims_overlap(claim, other):
                problems.append(_overlap_problem(cid, raw, other_cid, other_raw))
    return problems


def _existence_problems(
    writes: List[_Write], table: Mapping[str, Tuple[str, str]], files_by_repo: Any,
    planned: Mapping[str, Iterable[str]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    files = {str(k).lower(): v for k, v in (files_by_repo or {}).items()}
    problems: List[Dict[str, Any]] = []
    warnings: List[Dict[str, Any]] = []
    seen: Dict[str, Tuple[Set[str], Set[str], Set[str]]] = {}
    reported: Set[str] = set()  # repos already reported as unread or unreadable

    for write in writes:
        for raw, claim, is_new in write.claims:
            repo = claim.repo.lower()
            if repo not in table:
                continue
            spelling, read_class = table[repo]
            listing = files.get(repo)
            if read_class == "excluded" or listing == EXCLUDED:
                reason = f"{spelling} is excluded by io's rule and is never read; syntax and overlap were checked"
                if repo not in reported:
                    reported.add(repo)
                    warnings.append({
                        "code": "EXISTENCE_NOT_CHECKED", "message": reason, "field": "ownership_claims",
                        "repo": spelling, "existence": "not_checked",
                    })
                if REFUSE_UNVERIFIED_CLAIMS and is_new:
                    problems.append(_problem(
                        "CLAIM_PATH_NOT_FOUND", f"'{raw}' cannot be verified: {reason}",
                        claim=raw, component_id=write.cid, repo=spelling,
                    ))
                continue
            if not is_new:
                continue
            if listing is None:
                if repo not in reported:
                    reported.add(repo)
                    problems.append(_problem(
                        "OWNERSHIP_TREE_UNAVAILABLE",
                        f"the files of {spelling} could not be read, so its claims cannot be verified",
                        repo=spelling,
                    ))
                continue
            if repo not in seen:
                paths = set(listing)
                parents = {_parent(p) for p in paths}
                ancestors: Set[str] = set()
                for directory in parents:
                    while directory and directory not in ancestors:
                        ancestors.add(directory)
                        directory = _parent(directory)
                seen[repo] = (paths, parents, ancestors)
            paths, parents, ancestors = seen[repo]
            if claim.form == "file":
                found = claim.path in paths
            elif claim.form == "dir":
                found = claim.path in parents
            else:
                found = bool(paths) if not claim.path else claim.path in ancestors
            if not found and raw in (planned.get(write.cid) or ()):
                warnings.append({
                    "code": "CLAIM_PLANNED",
                    "message": f"'{raw}' is planned: it matches no file of {spelling} yet and counts from approval",
                    "field": "ownership_claims", "claim": raw, "component_id": write.cid,
                })
            elif not found:
                problems.append(_problem(
                    "CLAIM_PATH_NOT_FOUND", f"'{raw}' matches no tracked file of {spelling}",
                    claim=raw, component_id=write.cid,
                ))
    return problems, warnings


def _is_legacy_pass(write: _Write) -> bool:
    """Contract section 13.1: a row with no claims before and after the write passes
    CLAIMS_REQUIRED when the write leaves its component_class, project_id and ownership
    class as they were. An edit is refused only for a problem it creates."""
    before = write.before
    if before is None or _raw_claims(before) or _raw_claims(write.row):
        return False
    if any(_text(before.get(f)) != _text(write.row.get(f)) for f in ("component_class", "project_id")):
        return False
    return ownership_class(before) == ownership_class(write.row)


def _class_problems(writes: List[_Write], documentation_rows: Iterable[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    problems: List[Dict[str, Any]] = []
    written = {w.cid for w in writes}
    documentation: List[Tuple[str, str]] = [  # (project_id, component_id)
        (_text(r.get("project_id")), _text(r.get("component_id")))
        for r in documentation_rows or ()
        if _text(r.get("component_id")) not in written
        and not _is_ownership_kind(r) and not _is_proposal(r) and _counts_as_live(r)
        and ownership_class(r) == "documentation"
    ]
    fresh: List[_Write] = []
    for write in writes:
        if _is_released(write.row):
            continue
        cls = ownership_class(write.row)
        legacy = _is_legacy_pass(write)
        if cls == "code" and not _raw_claims(write.row) and not legacy:
            problems.append(_problem(
                "CLAIMS_REQUIRED", f"{write.cid} is a code component and needs at least one claim",
                component_id=write.cid,
                example_fix={"ownership_claims": ["owner/repo:dir/**"]},
            ))
        if cls == "documentation":
            became = write.before is not None and ownership_class(write.before) != "documentation"
            for raw, _, is_new in write.claims:
                if is_new or became:
                    problems.append(_problem(
                        "DOCUMENTATION_CLAIM",
                        f"{write.cid} is a documentation component and owns no code path",
                        claim=raw, component_id=write.cid, example_fix={"ownership_claims": []},
                    ))
            if _counts_as_live(write.row):
                # A restore makes a second live documentation component, so it is judged.
                if legacy and _counts_as_live(write.before):
                    documentation.append((_text(write.row.get("project_id")), write.cid))
                else:
                    fresh.append(write)

    # Checked after every standing row is listed, so that the order of the write does not matter.
    for write in fresh:
        project = _text(write.row.get("project_id"))
        others = sorted(cid for p, cid in documentation if p == project and cid != write.cid)
        if others:
            problems.append(_problem(
                "DOCUMENTATION_DUPLICATE",
                f"project {project} already has a documentation component: {others[0]}",
                field="component_class", component_id=write.cid,
                conflicts_with={"component_id": others[0]},
            ))
        documentation.append((project, write.cid))
    return problems


def _repo_dir_warnings(writes: List[_Write]) -> List[Dict[str, Any]]:
    warnings = []
    for write in writes:
        repo_dir = _text(write.row.get("component_repo_dir")).rstrip("/")
        if not repo_dir or repo_dir.startswith("meta:") or not write.claims:
            continue
        covered = any(claim_matches(c, repo_dir)
                      or (c.form != "file" and c.path == repo_dir)
                      or _under(c.path, repo_dir) and bool(c.path)
                      for _, c, _new in write.claims)
        if not covered:
            warnings.append({
                "code": "REPO_DIR_UNCLAIMED",
                "message": f"component_repo_dir '{repo_dir}' of {write.cid} is covered by none of its claims",
                "field": "component_repo_dir", "component_id": write.cid,
            })
    return warnings


def validate_rows(
    after_rows: Iterable[Mapping[str, Any]],
    before_rows: Iterable[Mapping[str, Any]],
    manifests: Any,
    documentation_rows: Iterable[Mapping[str, Any]],
    known_repos: Any,
    files_by_repo: Any,
    planned: Optional[Mapping[str, Iterable[str]]] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Every problem of a write, and its warnings. Writes nothing.

    ``after_rows`` are the rows as the write would leave them, ``before_rows`` the same
    rows as stored now (none for a create), matched by ``component_id``. An edit is
    refused only for a problem it creates: overlap, existence and documentation claims
    are judged on the claims the write adds. Raises ValueError when a manifest the
    overlap rule needs was not given.

    ``planned`` is component_id -> claims that may match no file yet (ENC-TSK-U28-0T): code
    that is still to be written needs its owner first. Such a claim is a warning, and every
    other rule still judges it.
    """
    table = _repo_table(known_repos)
    writes, problems = _read_writes(after_rows, before_rows)

    for write in writes:
        for raw, claim, is_new in write.claims:
            if is_new and claim.repo.lower() not in table:
                problems.append(_problem(
                    "CLAIM_REPO_UNKNOWN", f"{claim.repo} is not in the code registry",
                    claim=raw, component_id=write.cid,
                ))

    problems += _overlap_problems(writes, manifests, table)
    existence, warnings = _existence_problems(writes, table, files_by_repo, planned or {})
    problems += existence
    problems += _class_problems(writes, documentation_rows)
    warnings += _repo_dir_warnings(writes)
    problems.sort(key=lambda p: _PROBLEM_ORDER[p["code"]])
    return problems, warnings


def split_proposal_problems(
    problems: Iterable[Mapping[str, Any]], proposal_component_ids: Iterable[str]
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """(refusing, pending). A proposal is not refused for overlapping a component it
    does not change: io's screen shows that conflict (R2.6). Approval refuses it."""
    ids = set(proposal_component_ids)
    refusing: List[Dict[str, Any]] = []
    pending: List[Dict[str, Any]] = []
    for problem in problems:
        other = (problem.get("conflicts_with") or {}).get("component_id")
        target = pending if problem.get("code") == "CLAIM_OVERLAP" and other not in ids else refusing
        target.append(dict(problem))
    return refusing, pending


def problem_status(code: str) -> int:
    return PROBLEM_STATUS[code]


# ---------------------------------------------------------------------------
# Companion entries (R2.4)
# ---------------------------------------------------------------------------


def validate_companion_entries(entries: Any) -> Tuple[List[Dict[str, str]], List[Dict[str, Any]]]:
    """([{path, rule}] sorted by path, problems). A path is one exact file; ``rule``
    names the rule that forces the file and is required."""
    if not isinstance(entries, (list, tuple)):
        return [], [_problem("CLAIM_SYNTAX", "entries must be a list", field="entries")]
    clean: Dict[str, str] = {}
    problems: List[Dict[str, Any]] = []
    for i, entry in enumerate(entries):
        path = entry.get("path") if isinstance(entry, Mapping) else None
        rule = _text(entry.get("rule")) if isinstance(entry, Mapping) else ""
        field = f"entries[{i}]"
        why = _path_problem(path) if isinstance(path, str) else "path is required"
        if why:
            problems.append(_problem("CLAIM_SYNTAX", f"companion path is not one exact file: {why}",
                                     field=f"{field}.path"))
        elif not rule:
            problems.append(_problem("CLAIM_SYNTAX", f"'{path}' needs the rule that forces it",
                                     field=f"{field}.rule"))
        elif path in clean:
            problems.append(_problem("CLAIM_SYNTAX", f"'{path}' is listed twice", field=f"{field}.path"))
        else:
            clean[path] = rule
    return [{"path": p, "rule": clean[p]} for p in sorted(clean)], problems


# ---------------------------------------------------------------------------
# Tasks in work when a repository starts to refuse (BRD R5.2, ENC-TSK-U28-0E)
# ---------------------------------------------------------------------------

#: Days after the switch to ``enforce`` when the exemption of the tasks then in work ends.
#: io ruled 14 at the latest (DOC-6147AC528330, question 2.4).
EXEMPT_DAYS = 14

#: The statuses of a task in work: every one between open and closed, the two older names
#: included. A task that is checked out always has one of them.
WORK_STATUSES = ("in-progress", "coding-complete", "committed", "pushed", "pr", "merged-main",
                 "deploy-init", "deploy-success", "deployed", "coding-updates")

_STAMP = "%Y-%m-%dT%H:%M:%SZ"


def _moment(value: Any) -> Optional[datetime]:
    try:
        moment = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment if moment.tzinfo else None


def exemption_end(since: str) -> str:
    """The end of an exemption that starts at ``since``. Raises ValueError for another form."""
    return (datetime.strptime(since, _STAMP) + timedelta(days=EXEMPT_DAYS)).strftime(_STAMP)


def exempt_until(row: Optional[Mapping[str, Any]], task_id: str, *, closed_at: Any = None,
                 now: Optional[datetime] = None) -> Optional[str]:
    """When the exemption of one task under one scope mode row ends, or None when it has none.

    ``row`` is a stored mode row. At the write that made it refuse, it got the ids of the tasks
    then in work (``exempt_tasks``), that moment (``enforce_since``) and the end
    (``exempt_until``). No later write adds an id or moves the end. An exempt task is judged as
    in observe. It stops being exempt at the end, or once it was closed after the switch, so a
    reopened task is judged like a new one. Anything missing or malformed is no exemption.
    """
    if not row or row.get("mode") != "enforce" or not task_id:
        return None
    listed = row.get("exempt_tasks")
    if not isinstance(listed, (list, tuple, set)) or str(task_id).upper() not in listed:
        return None
    since, end = _moment(row.get("enforce_since")), _moment(row.get("exempt_until"))
    if since is None or end is None or (now or datetime.now(timezone.utc)) >= end:
        return None
    if closed_at:
        closed = _moment(closed_at)
        if closed is None or closed >= since:
            return None
    return end.astimezone(timezone.utc).strftime(_STAMP)
