"""repo_add.py -- add a repository: the rules of the approval card, and create-or-adopt.

ENC-TSK-U34. An agent asks by filing an ENC-FTR-121 card, mutation_type ``repo_add``. io approves it in
his queue. The apply then (1) creates the repository in the organization, or adopts it when it already
exists and the App can see it, and (2) writes its registry entry on the project record. Nothing here
runs without an approved card: the caller (coordination_api) checks the card before it calls ``ensure``.

What a card can never do: name another owner than the App's organization, give the desk a merge without
io's word (the entry carries no merge mark, which means io's word), delete a repository, or change the
visibility or settings of one that exists.

ENC-TSK-U28-0W: with ``grant_write`` the same card asks for one thing only, the write mark of a repository
that is already registered on the card's project. Nothing is called on GitHub and nothing else in the entry
changes. An entry that carries its own merge or train permission is refused, because the write mark would
switch that on too.

This module is pure: no AWS and no network. ``ensure`` takes the GitHub call as an argument. It is
vendored to function roots through ``.build_extras`` from this one source.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, Mapping, Tuple

MUTATION_TYPE = "repo_add"
PAYLOAD_FIELDS = ("repo", "private", "description", "tied_to_other_people")
GRANT_FIELD = "grant_write"
DESCRIPTION_MAX = 200
_REPO_RE = re.compile(r"([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9._-]{1,100})")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

#: gh(method, path, body) -> (status, parsed body)
GitHubCall = Callable[[str, str, Any], Tuple[int, Any]]


class RepoAddError(ValueError):
    """The repository could not be added. ``code`` is stable; the message is for a person."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def split_repo(value: Any) -> Tuple[str, str]:
    """(owner, name), or ("", "") when the value is not a plain, legal owner/name."""
    m = _REPO_RE.fullmatch(value) if isinstance(value, str) else None
    if not m or m.group(2) in (".", "..") or m.group(2).lower().endswith((".git", ".wiki")):
        return "", ""
    return m.group(1), m.group(2)


def grants_write(payload: Mapping[str, Any]) -> bool:
    """True for the card that only turns on the write mark of a registered repository."""
    return payload.get(GRANT_FIELD) is True


def validate_payload(payload: Any) -> str:
    """'' when the card's payload is well formed, else what is wrong with it."""
    if not isinstance(payload, Mapping):
        return "payload must be an object"
    if GRANT_FIELD in payload:
        if not grants_write(payload):
            return f"payload.{GRANT_FIELD} must be true; leave it out to add a repository"
        if set(payload) != {"repo", GRANT_FIELD}:
            return f"a repo_add card with {GRANT_FIELD} accepts only ['repo', '{GRANT_FIELD}']"
        return "" if split_repo(payload.get("repo"))[1] else "payload.repo must be 'owner/name', a legal GitHub repository name"
    unknown = sorted(set(payload) - set(PAYLOAD_FIELDS))
    if unknown:
        return f"repo_add accepts only {list(PAYLOAD_FIELDS)}; not {unknown}"
    if not split_repo(payload.get("repo"))[1]:
        return "payload.repo must be 'owner/name', a legal GitHub repository name"
    for field in ("private", "tied_to_other_people"):
        if field in payload and not isinstance(payload[field], bool):
            return f"payload.{field} must be true or false"
    if "description" in payload:
        text = payload["description"]
        if not isinstance(text, str) or len(text) > DESCRIPTION_MAX or _CONTROL_RE.search(text):
            return f"payload.description must be one line of at most {DESCRIPTION_MAX} characters"
    return ""


def grant_problem(repo: str, entry: Any) -> str:
    """'' when turning on the write mark of this entry gives exactly that and nothing more."""
    if not isinstance(entry, Mapping):
        return f"{repo} has no readable registry entry"
    if entry.get("write") is True:
        return f"agents may already write to {repo}"
    if entry.get("merge_mark") not in (None, "io_word") or entry.get("trains") not in (None, False):
        return f"the entry of {repo} carries its own merge or train permission, which the write mark would switch on; io changes that entry himself"
    return ""


def placement_problem(payload: Mapping[str, Any], organization: str, registry: Mapping[str, Mapping[str, Any]],
                      project_id: str = "") -> str:
    """'' when the repository belongs to the App's organization and no project lists it yet. With grant_write:
    when the card's own project lists it and the write mark is the only thing missing."""
    owner, name = split_repo(payload.get("repo"))
    if not organization or owner.lower() != organization.lower():
        return f"a repository can only be added in the organization {organization or '(not configured)'}"
    row = registry.get(f"{owner}/{name}".lower())
    if grants_write(payload):
        if not row:
            return f"{owner}/{name} is not registered on any project; ask for it without {GRANT_FIELD}"
        if not project_id or row.get("project_id") != project_id:
            return f"{owner}/{name} is registered on project '{row.get('project_id')}'; file the card against a task of that project"
        return grant_problem(f"{owner}/{name}", row.get("entry"))
    if row:
        return f"{owner}/{name} is already registered on project '{row.get('project_id')}'"
    return ""


def wants_private(payload: Mapping[str, Any]) -> bool:
    """Private unless the card says public in so many words."""
    return payload.get("private") is not False


def registry_entry(payload: Mapping[str, Any], full_name: str) -> Dict[str, Any]:
    """The code_repos entry io approves. No merge mark: a merge needs io's word. A repository tied to
    other people is not readable (D-25: that takes io's mark with a clean scan)."""
    tied = payload.get("tied_to_other_people") is True
    return {
        "repo": full_name,
        "read_class": "excluded" if tied else "readable",
        "write": True,
        "tied_to_other_people": tied,
    }


def card_text(payload: Mapping[str, Any], project_id: str) -> Dict[str, Any]:
    """What io reads on the card."""
    if grants_write(payload):
        return {
            "repo": payload.get("repo"),
            "project": project_id,
            "what_happens": "Turns on writing for a repository that is already registered on this project. Nothing changes "
                            "on GitHub, and nothing else in its entry changes.",
            "agents_may": "commit to their own branches there, and open and update pull requests",
            "merges": "Only on your word.",
        }
    tied = payload.get("tied_to_other_people") is True
    out = {
        "repo": payload.get("repo"),
        "visibility": "private" if wants_private(payload) else "PUBLIC: anyone on the internet can read it",
        "project": project_id,
        "what_happens": "Creates the repository with a README if it does not exist, then registers it on the project. "
                        "One that already exists is registered as it is; its visibility and settings are not changed.",
        "agents_may": ("open and update pull requests; code reading stays off because it is tied to other people"
                       if tied else "read all its code, including code already there, and open and update pull requests"),
        "tied_to_other_people": "yes, says the requester" if tied else "no, says the requester",
        "merges": "Only on your word.",
        "protection": "None: a new repository starts without branch rules or a deploy gate.",
    }
    if payload.get("description"):
        out["description"] = payload["description"]
    return out


def card_title(payload: Mapping[str, Any]) -> str:
    """The queue row's title. The server writes it, so it cannot say less than the card does."""
    if grants_write(payload):
        return f"Let agents open pull requests in {payload.get('repo')}"
    return f"Add {'private' if wants_private(payload) else 'PUBLIC'} repository {payload.get('repo')}"


def _message(data: Any) -> str:
    text = str(data.get("message") or data.get("error") or "") if isinstance(data, Mapping) else ""
    errors = data.get("errors") if isinstance(data, Mapping) else None
    if isinstance(errors, list):
        text += " " + " ".join(str(e.get("message") or "") for e in errors if isinstance(e, Mapping))
    return text.strip()[:300]


def _found(data: Any, owner: str, name: str, created: bool) -> Dict[str, Any]:
    full = str(data.get("full_name") or "") if isinstance(data, Mapping) else ""
    if full.lower() != f"{owner}/{name}".lower():
        # GitHub answers a renamed repository under its new name; that is not the one io approved.
        raise RepoAddError("REPO_NAME_MISMATCH", f"GitHub answered with {full or 'no name'} for {owner}/{name}; nothing was registered")
    if not isinstance(data.get("private"), bool):
        raise RepoAddError("GITHUB_UNEXPECTED", "GitHub did not say whether the repository is private; nothing was registered")
    return {"repo": full, "created": created, "private": data["private"], "url": str(data.get("html_url") or "")}


def ensure(gh: GitHubCall, payload: Mapping[str, Any]) -> Dict[str, Any]:
    """Create the repository, or adopt it when it exists. Raises RepoAddError; never changes one that exists.

    Safe to repeat: after a create whose answer was lost, the next run finds the repository and adopts it."""
    owner, name = split_repo(payload.get("repo"))
    status, data = gh("GET", f"/repos/{owner}/{name}", None)
    if status == 200:
        there = _found(data, owner, name, created=False)
        if wants_private(payload) and not there["private"]:
            # Also the retry after a create that came back public: it must not slip in as an adoption.
            raise RepoAddError(
                "VISIBILITY_MISMATCH",
                f"{there['repo']} exists and is PUBLIC, but the card says private; it was not registered",
            )
        return there
    if status != 404:
        raise RepoAddError("GITHUB_READ_FAILED", f"GitHub answered {status} when asked for {owner}/{name}: {_message(data)}")
    # auto_init: a first commit (a README) on the default branch, so the first pull request has a base and
    # component claims have a tree to read (ENC-PLN-116). Without it no code could arrive except by a direct push.
    body: Dict[str, Any] = {"name": name, "private": wants_private(payload), "auto_init": True}
    if payload.get("description"):
        body["description"] = payload["description"]
    status, data = gh("POST", f"/orgs/{owner}/repos", body)
    if status == 201:
        made = _found(data, owner, name, created=True)
        if made["private"] is not body["private"]:
            raise RepoAddError(
                "VISIBILITY_NOT_HONORED",
                f"{made['repo']} was created {'private' if made['private'] else 'PUBLIC'}, not as approved; it was not registered",
            )
        return made
    if status == 422 and "already exists" in _message(data).lower():
        raise RepoAddError("REPO_NOT_VISIBLE", f"{owner}/{name} exists but the App cannot see it; give the App access to it, then retry")
    if status in (401, 403, 404):
        raise RepoAddError("CREATE_NOT_PERMITTED", f"GitHub refused the create ({status}): {_message(data)}")
    raise RepoAddError("CREATE_FAILED", f"GitHub answered {status} to the create; it may or may not exist, a retry checks first: {_message(data)}")
