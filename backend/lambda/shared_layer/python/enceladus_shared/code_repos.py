"""code_repos.py -- the repo registry on project records, and its one resolver.

ENC-TSK-T64-0A (BRD DOC-DAA271DB76AF section 5.2, D-17, D-18, D-23, D-25 to D-27).

A project record carries ``code_repos``: a list of entries, one per repo the
project owns. Every new path that decides whether a repo may be read, written,
accepted from a webhook or merged derives that decision from this list, through
the functions here. Nothing else resolves a repo for those paths.

Entry fields::

    repo                  "owner/name" (required)
    read_class            "readable" | "excluded" (required)
    write                 bool, the desk's write flag (required; independent of
                          read_class, D-28)
    merge_mark            "io_word" | "when_green" (optional; absent == io_word,
                          D-23 and section 5.2: a repo with no mark needs io's word)
    default_ref           optional default read ref (a branch or tag name)
    tied_to_other_people  bool (optional, default false); io sets it
    scan_run_id           optional id of a clean scan of the repo (D-25)
    trains                optional bool: True lets the desk build trains on the repo
                          (ENC-TSK-V46, BRD DOC-90586B972525 section 3.6). Absent == off.
                          io sets it with his own signed-in PUT; a seed and a repo_add
                          card cannot. ``trains_enabled`` is the only reader.
    note                  optional short text (counts and states, never values)

Rules enforced here:

* No inheritance (D-18). ``project_entries`` reads the entries on the one record
  it is given. It never looks at a parent, a child, or the single ``repo`` field
  that the checkout service still reads.
* A repo no project lists is unclassified, and unclassified fails closed
  (``classify`` returns ``"unclassified"``; ``may_read`` / ``may_write`` return False).
* A readable mark on an entry flagged ``tied_to_other_people`` is refused unless
  the entry carries a ``scan_run_id`` (D-25). The refusal names io's rule and the
  evidence that would change it.
* A repo has one home: the same repo on two projects is refused.
* Trains are off unless the entry says ``trains: true``, and never on for a repo in
  ``TRAINS_NEVER``, whatever its entry says (BRD DOC-90586B972525 3.6 rules 5 and 6).

An older copy of this module drops an entry with a field it does not know, so ``trains``
may be written only once every function that vendors the module carries this version.

This module is pure: it imports nothing from AWS at module level, and the DynamoDB
helpers take a low-level client. It is vendored to function roots through
``.build_extras`` from this one source, the way github_app_auth.py is.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

__all__ = [
    "READ_CLASSES",
    "MERGE_MARKS",
    "ENTRY_FIELDS",
    "SCAN_REQUIRED_CODE",
    "CodeReposError",
    "normalize_repo",
    "validate_entry",
    "validate_entries",
    "project_entries",
    "build_registry",
    "classify",
    "lookup",
    "may_read",
    "may_write",
    "readable_repos",
    "writable_repos",
    "effective_merge_mark",
    "TRAINS_NEVER",
    "trains_enabled",
    "excluded_refusal",
    "unclassified_refusal",
    "load_project_entries",
    "load_registry",
    "plan_seed",
]

READ_CLASSES = ("readable", "excluded")
MERGE_MARKS = ("io_word", "when_green")
ENTRY_FIELDS = (
    "repo",
    "read_class",
    "write",
    "merge_mark",
    "default_ref",
    "tied_to_other_people",
    "scan_run_id",
    "trains",
    "note",
)
#: Repos where a train is refused whatever the entry says. Lowered names. enceladus: its commit gate
#: runs from its own base branch and does not know trains (BRD 3.6); leaving this set is a code change.
TRAINS_NEVER = frozenset({"nx-2021-l/enceladus"})
SCAN_REQUIRED_CODE = "SCAN_RUN_REQUIRED"

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_REF_RE = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")
_SCAN_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_NOTE_MAX = 200


class CodeReposError(ValueError):
    """A registry rule was broken. ``code`` is stable; ``errors`` lists each problem."""

    def __init__(self, message: str, code: str = "INVALID_INPUT", errors: Optional[List[Dict[str, Any]]] = None):
        super().__init__(message)
        self.code = code
        self.errors = errors or []


def normalize_repo(value: Any) -> Optional[str]:
    """Return ``owner/name`` for a plain or URL form, else None. Case is kept."""
    text = str(value or "").strip()
    if not text:
        return None
    for prefix in ("https://github.com/", "http://github.com/", "github.com/"):
        if text.lower().startswith(prefix):
            text = text[len(prefix):]
            break
    text = text.strip("/")
    if text.endswith(".git"):
        text = text[:-4]
    if not _REPO_RE.match(text):
        return None
    return text


def _key(repo: str) -> str:
    """GitHub names are case-insensitive: compare on the lowered form."""
    return repo.lower()


def _problem(pointer: str, code: str, message: str) -> Dict[str, Any]:
    return {"pointer": pointer, "code": code, "message": message}


def validate_entry(raw: Any, index: int = 0) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    """Validate one entry. Returns (normalized entry, problems); entry is None on any problem."""
    base = f"/entries/{index}"
    problems: List[Dict[str, Any]] = []
    if not isinstance(raw, Mapping):
        return None, [_problem(base, "INVALID_INPUT", "entry must be an object")]

    unknown = sorted(set(raw.keys()) - set(ENTRY_FIELDS))
    for name in unknown:
        problems.append(_problem(f"{base}/{name}", "INVALID_INPUT", f"unknown field '{name}'"))

    repo = normalize_repo(raw.get("repo"))
    if not repo:
        problems.append(_problem(f"{base}/repo", "INVALID_INPUT", "repo must be 'owner/name'"))

    read_class = raw.get("read_class")
    if read_class not in READ_CLASSES:
        problems.append(
            _problem(f"{base}/read_class", "INVALID_INPUT", f"read_class must be one of {list(READ_CLASSES)}")
        )

    write = raw.get("write")
    if not isinstance(write, bool):
        problems.append(_problem(f"{base}/write", "INVALID_INPUT", "write must be a boolean"))

    merge_mark = raw.get("merge_mark")
    if merge_mark is not None and merge_mark not in MERGE_MARKS:
        problems.append(
            _problem(f"{base}/merge_mark", "INVALID_INPUT", f"merge_mark must be one of {list(MERGE_MARKS)} or absent")
        )

    default_ref = raw.get("default_ref")
    if default_ref is not None and not (isinstance(default_ref, str) and _REF_RE.match(default_ref)):
        problems.append(_problem(f"{base}/default_ref", "INVALID_INPUT", "default_ref must be a ref name"))

    tied = raw.get("tied_to_other_people", False)
    if not isinstance(tied, bool):
        problems.append(_problem(f"{base}/tied_to_other_people", "INVALID_INPUT", "must be a boolean"))
        tied = False

    scan_run_id = raw.get("scan_run_id")
    if scan_run_id is not None and not (isinstance(scan_run_id, str) and _SCAN_RE.match(scan_run_id)):
        problems.append(_problem(f"{base}/scan_run_id", "INVALID_INPUT", "scan_run_id must be a run id"))

    trains = raw.get("trains")
    if trains is not None and not isinstance(trains, bool):
        problems.append(_problem(f"{base}/trains", "INVALID_INPUT", "trains must be a boolean or absent"))

    note = raw.get("note")
    if note is not None and not (isinstance(note, str) and 0 < len(note) <= _NOTE_MAX):
        problems.append(_problem(f"{base}/note", "INVALID_INPUT", f"note must be 1 to {_NOTE_MAX} characters"))

    # D-25 / A-15: the mark without its evidence is unrepresentable.
    if read_class == "readable" and tied is True and not scan_run_id:
        problems.append(
            _problem(
                f"{base}/scan_run_id",
                SCAN_REQUIRED_CODE,
                "This repo is tied to other people. It is excluded by io's rule and becomes readable "
                "only by io's mark carrying the run id of a clean scan of the repo (BRD D-25). "
                "Supply scan_run_id from a recorded clean scan.",
            )
        )

    if problems:
        return None, problems

    entry: Dict[str, Any] = {
        "repo": repo,
        "read_class": read_class,
        "write": write,
        "tied_to_other_people": tied,
    }
    if merge_mark is not None:
        entry["merge_mark"] = merge_mark
    if default_ref is not None:
        entry["default_ref"] = default_ref
    if scan_run_id is not None:
        entry["scan_run_id"] = scan_run_id
    if trains is not None:
        entry["trains"] = trains
    if note is not None:
        entry["note"] = note
    return entry, []


def validate_entries(raw_entries: Any) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Validate a project's whole list, including duplicates inside it."""
    if not isinstance(raw_entries, (list, tuple)):
        return [], [_problem("/entries", "INVALID_INPUT", "entries must be a list")]
    out: List[Dict[str, Any]] = []
    problems: List[Dict[str, Any]] = []
    seen: Dict[str, int] = {}
    for i, raw in enumerate(raw_entries):
        entry, errs = validate_entry(raw, i)
        problems.extend(errs)
        if entry is None:
            continue
        k = _key(entry["repo"])
        if k in seen:
            problems.append(_problem(f"/entries/{i}/repo", "DUPLICATE_REPO", f"repo already listed at /entries/{seen[k]}"))
            continue
        seen[k] = i
        out.append(entry)
    return (out if not problems else []), problems


def project_entries(project_item: Optional[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """The entries on this one project record. No parent, no child, no ``repo`` field (D-18).

    A stored entry that no longer validates is dropped, so a damaged record fails closed
    instead of widening access.
    """
    if not project_item:
        return []
    stored = project_item.get("code_repos")
    if not isinstance(stored, (list, tuple)):
        return []
    out: List[Dict[str, Any]] = []
    for i, raw in enumerate(stored):
        entry, errs = validate_entry(raw, i)
        if entry is not None and not errs:
            out.append(entry)
    return out


def build_registry(project_items: Iterable[Mapping[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Map lowered repo -> {"project_id", "entry"} across all project records.

    A repo listed by two projects has no single home, so it is dropped from the map
    (fail closed) and nothing is guessed.
    """
    registry: Dict[str, Dict[str, Any]] = {}
    conflicted: set = set()
    for item in project_items:
        pid = str(item.get("project_id") or "")
        for entry in project_entries(item):
            k = _key(entry["repo"])
            if k in registry or k in conflicted:
                registry.pop(k, None)
                conflicted.add(k)
                continue
            registry[k] = {"project_id": pid, "entry": entry}
    return registry


def lookup(registry: Mapping[str, Mapping[str, Any]], repo: Any) -> Optional[Mapping[str, Any]]:
    name = normalize_repo(repo)
    if not name:
        return None
    return registry.get(_key(name))


def classify(registry: Mapping[str, Mapping[str, Any]], repo: Any) -> str:
    """"readable", "excluded" or "unclassified". Unclassified fails closed everywhere."""
    found = lookup(registry, repo)
    if not found:
        return "unclassified"
    return str(found["entry"]["read_class"])


def may_read(registry: Mapping[str, Mapping[str, Any]], repo: Any) -> bool:
    return classify(registry, repo) == "readable"


def may_write(registry: Mapping[str, Mapping[str, Any]], repo: Any) -> bool:
    found = lookup(registry, repo)
    return bool(found and found["entry"].get("write") is True)


def readable_repos(registry: Mapping[str, Mapping[str, Any]]) -> List[str]:
    return sorted(v["entry"]["repo"] for v in registry.values() if v["entry"]["read_class"] == "readable")


def writable_repos(registry: Mapping[str, Mapping[str, Any]]) -> List[str]:
    return sorted(v["entry"]["repo"] for v in registry.values() if v["entry"].get("write") is True)


def effective_merge_mark(entry: Optional[Mapping[str, Any]]) -> str:
    """A repo with no merge mark is treated as io's word (section 5.2)."""
    mark = (entry or {}).get("merge_mark")
    return mark if mark in MERGE_MARKS else "io_word"


def trains_enabled(entry: Optional[Mapping[str, Any]]) -> bool:
    """True only for a valid, writable entry marked ``trains: true`` on a repo outside ``TRAINS_NEVER``."""
    repo = normalize_repo((entry or {}).get("repo"))
    if not repo or _key(repo) in TRAINS_NEVER:
        return False
    return entry.get("trains") is True and entry.get("write") is True


def excluded_refusal(repo: str) -> str:
    """Text for a read of an excluded repo (A-15 r2): never "cannot read"."""
    return (
        f"{repo} is excluded by io's rule. A repo tied to other people becomes readable only by "
        "io's mark, and the mark must carry the run id of a clean scan of that repo."
    )


def unclassified_refusal(repo: str) -> str:
    return (
        f"{repo} is not classified in the repo registry, so it fails closed. io marks a repo "
        "readable or excluded on its project record."
    )


# ---------------------------------------------------------------------------
# DynamoDB helpers (low-level client; AWS types imported lazily)
# ---------------------------------------------------------------------------

def _deserialize_item(raw: Mapping[str, Any]) -> Dict[str, Any]:
    from boto3.dynamodb.types import TypeDeserializer  # lazy: keeps the module importable anywhere

    d = TypeDeserializer()
    return {k: d.deserialize(v) for k, v in raw.items()}


def load_project_entries(ddb: Any, table: str, project_id: str) -> List[Dict[str, Any]]:
    """The entries on one project record, by one consistent read. Nothing else is read."""
    resp = ddb.get_item(
        TableName=table,
        Key={"project_id": {"S": project_id}},
        ConsistentRead=True,
        ProjectionExpression="project_id, code_repos",
    )
    item = resp.get("Item")
    return project_entries(_deserialize_item(item)) if item else []


def load_registry(ddb: Any, table: str) -> Dict[str, Dict[str, Any]]:
    """The registry across every project record (one paginated scan of two attributes)."""
    items: List[Dict[str, Any]] = []
    kwargs: Dict[str, Any] = {"TableName": table, "ProjectionExpression": "project_id, code_repos"}
    while True:
        resp = ddb.scan(**kwargs)
        items.extend(_deserialize_item(i) for i in resp.get("Items", []))
        if not resp.get("LastEvaluatedKey"):
            break
        kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]
    return build_registry(items)


def plan_seed(
    seed: Any,
    existing_project_ids: Iterable[str],
    registry: Mapping[str, Mapping[str, Any]],
) -> Tuple[Dict[str, List[Dict[str, Any]]], List[Dict[str, Any]]]:
    """Check a seed (a list of {"project_id", "entry"}) before any write.

    Returns ({project_id: [entries]}, problems). The seed is refused when the registry
    already holds an entry (D-27: after the seed a mark changes only by io), when a
    project does not exist, or when any entry or repo is invalid or repeated.
    """
    problems: List[Dict[str, Any]] = []
    if registry:
        return {}, [_problem("/", "ALREADY_SEEDED", "the registry already holds entries; after the seed a mark changes only by io")]
    if not isinstance(seed, (list, tuple)) or not seed:
        return {}, [_problem("/seed", "INVALID_INPUT", "seed must be a non-empty list of {project_id, entry}")]

    known = set(existing_project_ids)
    grouped: Dict[str, List[Any]] = {}
    for i, row in enumerate(seed):
        pid = str((row or {}).get("project_id") or "") if isinstance(row, Mapping) else ""
        if not pid:
            problems.append(_problem(f"/seed/{i}/project_id", "INVALID_INPUT", "project_id is required"))
            continue
        if pid not in known:
            problems.append(_problem(f"/seed/{i}/project_id", "PROJECT_NOT_FOUND", f"project '{pid}' does not exist"))
            continue
        if isinstance(row.get("entry"), Mapping) and "trains" in row["entry"]:
            # The seed runs on the internal key; only io turns trains on (BRD DOC-90586B972525 3.6 rule 6).
            problems.append(_problem(f"/seed/{i}/entry/trains", "INVALID_INPUT", "a seed cannot carry trains; only io sets it"))
            continue
        grouped.setdefault(pid, []).append(row.get("entry"))

    plan: Dict[str, List[Dict[str, Any]]] = {}
    seen_repos: Dict[str, str] = {}
    for pid, raws in grouped.items():
        entries, errs = validate_entries(raws)
        for e in errs:
            problems.append({**e, "pointer": f"/seed[{pid}]{e['pointer']}"})
        for entry in entries:
            k = _key(entry["repo"])
            if k in seen_repos and seen_repos[k] != pid:
                problems.append(_problem(f"/seed[{pid}]", "DUPLICATE_REPO", f"{entry['repo']} is also listed under '{seen_repos[k]}'"))
            seen_repos[k] = pid
        if not errs:
            plan[pid] = entries
    return ({} if problems else plan), problems
