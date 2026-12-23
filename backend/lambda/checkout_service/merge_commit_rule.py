"""ENC-TSK-T66-0W (ENC-PLN-109 lane D): merged-main only on a pull request that carries the task's own commit.

_validate_pr_merged compares merged_at only, so a task at ``pr`` could be advanced to merged-main with another task's
merged pull request. The rule: the commit the task recorded at ``committed`` must be in the merged code, that is

  1. the pull request's head (a plain or merge-commit merge), or
  2. one of the pull request's commits (a squash or rebase merge leaves the branch commits only in this list;
     GitHub lists at most 250, so a longer pull request is settled by 3.), or
  3. an ancestor of the pull request's merge commit that the pull request brought, that is not already in the base
     before the merge (a combined pull request, a promote, a long pull request).

Pure: the GitHub read is injected as ``get(path) -> (status, body)`` so the service passes its own authenticated reader
and a test passes a fake. A GitHub answer that is not a clear yes or no is MergeReadError (the caller answers 503,
retryable, and writes nothing).
"""
import re
from typing import Any, Callable, Dict, Tuple

COMMITS_PER_PAGE = 100
COMMITS_MAX_PAGES = 3  # GitHub returns at most 250 commits for a pull request
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")

GitHubGet = Callable[[str], Tuple[int, Any]]


class MergeReadError(Exception):
    """GitHub could not be read well enough to decide."""

    def __init__(self, what: str, status: int):
        super().__init__(f"{what} (GitHub answered {status})")
        self.what = what
        self.status = status


def normalize_sha(value: Any) -> str:
    sha = str(value or "").strip().lower()
    return sha if _SHA_RE.match(sha) else ""


def commit_in_merge(get: GitHubGet, owner: str, repo: str, pr_id: int, commit_sha: str) -> Dict[str, Any]:
    """Decide whether commit_sha is in the merged code of pull request pr_id.

    Returns {"in_merge": bool, "how": "pr_head"|"pr_commit"|"ancestor_of_merge_commit"|None, "pr_head": sha,
    "merge_commit": sha, "pr_commits": int, "checked_commits": int}. Raises MergeReadError.
    """
    sha = normalize_sha(commit_sha)
    base = f"/repos/{owner}/{repo}"
    status, pr = get(f"{base}/pulls/{pr_id}")
    if status != 200 or not isinstance(pr, dict):
        raise MergeReadError(f"could not read pull request #{pr_id}", status)
    head = normalize_sha((pr.get("head") or {}).get("sha"))
    merge_commit = normalize_sha(pr.get("merge_commit_sha"))
    total = int(pr.get("commits") or 0)
    out: Dict[str, Any] = {
        "in_merge": False, "how": None, "pr_head": head, "merge_commit": merge_commit,
        "pr_commits": total, "checked_commits": 0,
    }
    if sha and sha == head:
        out.update(in_merge=True, how="pr_head")
        return out

    checked = 0
    for page in range(1, COMMITS_MAX_PAGES + 1):
        status, commits = get(f"{base}/pulls/{pr_id}/commits?per_page={COMMITS_PER_PAGE}&page={page}")
        if status != 200 or not isinstance(commits, list):
            raise MergeReadError(f"could not read the commits of pull request #{pr_id}", status)
        checked += len(commits)
        if sha and any(normalize_sha(c.get("sha")) == sha for c in commits if isinstance(c, dict)):
            out.update(in_merge=True, how="pr_commit", checked_commits=checked)
            return out
        if len(commits) < COMMITS_PER_PAGE:
            break
    out["checked_commits"] = checked

    if sha and merge_commit:
        if not _is_ancestor(get, base, sha, merge_commit, f"with the merge commit of pull request #{pr_id}"):
            return out
        if sha == merge_commit:
            out.update(in_merge=True, how="ancestor_of_merge_commit")
            return out
        # The commit is in the merge commit's history. It is this pull request's only if the pull request brought it:
        # a commit that was already in the base before the merge (the first parent) belongs to an earlier merge, and a
        # later pull request must not be able to vouch for it.
        status, merge_body = get(f"{base}/commits/{merge_commit}")
        if status != 200 or not isinstance(merge_body, dict):
            raise MergeReadError(f"could not read the merge commit of pull request #{pr_id}", status)
        parents = [normalize_sha(p.get("sha")) for p in (merge_body.get("parents") or []) if isinstance(p, dict)]
        if parents and parents[0] and _is_ancestor(get, base, sha, parents[0], f"with the base of pull request #{pr_id}"):
            out["already_on_base"] = True
            return out
        out.update(in_merge=True, how="ancestor_of_merge_commit")
    return out


def _is_ancestor(get: GitHubGet, base: str, sha: str, descendant: str, what: str) -> bool:
    """True when sha is descendant or one of its ancestors (GitHub compare sha...descendant is ahead or identical)."""
    status, body = get(f"{base}/compare/{sha}...{descendant}?per_page=1")
    if status == 200 and isinstance(body, dict):
        return body.get("status") in ("ahead", "identical")
    if status in (404, 422):
        return False  # GitHub does not know the commit, or the two share no history
    raise MergeReadError(f"could not compare the commit {what}", status)
