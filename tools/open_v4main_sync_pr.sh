#!/usr/bin/env bash
# Open one PR (ready for review, not a draft) carrying main's content to v4/main. Never merges.
# ENC-TSK-U07-0F (DOC-0084FDA399CA G1): it was a draft, and the desk's github.pr.merge refuses a draft, so io had to click
# Ready for review on PR 2104. Ready is not weaker: this workflow never merges, branch protection still applies.
# Called by .github/workflows/sync-main-to-v4main.yml (ENC-ISS-927 / ENC-TSK-T41).
# Env: GH_TOKEN, REPO (owner/name), RUN_ID. Needs full history.
set -euo pipefail

PREFIX="auto/sync-main-to-v4main-"
BOT_EMAIL="41898282+github-actions[bot]@users.noreply.github.com"

git config user.name "github-actions[bot]"
git config user.email "$BOT_EMAIL"
git fetch --quiet origin '+refs/heads/*:refs/remotes/origin/*'

MAIN_SHA="$(git rev-parse origin/main)"
V4_SHA="$(git rev-parse origin/v4/main)"

DRIFT="$(python3 tools/v4main_drift.py report --main-ref "$MAIN_SHA" --v4-ref "$V4_SHA")"
if [ -z "$DRIFT" ]; then
  echo "v4/main has all of main's content. Nothing to do."
  exit 0
fi
echo "v4/main ($V4_SHA) lacks changes from main ($MAIN_SHA):"
echo "$DRIFT"

OPEN_PRS="$(gh api "/repos/$REPO/pulls?state=open&base=v4/main&per_page=100" \
  --jq ".[] | select(.head.repo.full_name == \"$REPO\") | select(.head.ref | startswith(\"$PREFIX\")) | \"\(.number) \(.head.ref)\"")"

while read -r NUMBER REF; do
  [ -n "$NUMBER" ] || continue
  if git merge-base --is-ancestor "$MAIN_SHA" "origin/$REF"; then
    echo "Sync PR #$NUMBER already carries main at $MAIN_SHA. Nothing to do."
    exit 0
  fi
done <<< "$OPEN_PRS"

BRANCH="${PREFIX}${MAIN_SHA:0:12}-${RUN_ID}"
NOTE=""

create_branch_at_main() {
  # The API, not a push: this ref points at a commit GitHub already has.
  gh api -X POST "/repos/$REPO/git/refs" -f ref="refs/heads/$BRANCH" -f sha="$MAIN_SHA" >/dev/null
}

if git merge-base --is-ancestor "$V4_SHA" "$MAIN_SHA"; then
  create_branch_at_main
else
  git checkout --quiet --detach "$MAIN_SHA"
  if git merge --quiet --no-edit -m "Merge v4/main into the main -> v4/main sync branch" "$V4_SHA" \
    && git push --quiet origin "HEAD:refs/heads/$BRANCH"; then
    NOTE="v4/main has its own commits, so this branch already merges them in."
  else
    git merge --abort 2>/dev/null || true
    create_branch_at_main
    NOTE="**Needs a hand:** v4/main has its own commits and they could not be merged in automatically. Merge v4/main into this branch and resolve any conflicts, keeping both sides' work."
  fi
fi

BODY="$(cat <<EOF
Brings main at $MAIN_SHA into v4/main (ENC-ISS-927). Until this merges, gamma Lambda deploys from v4/main are blocked if main has deployable changes v4/main lacks.

$NOTE

- Use a **merge commit**, not squash or rebase.
- Merging deploys gamma, not production.
- A PR opened by this workflow starts no pull_request checks: start them with github.run.start (execute, io_word true or the lease), or close and reopen this PR.

Opened by sync-main-to-v4main.yml, which never merges. Exempt from the CCI requirement by branch name.
EOF
)"

PR_URL="$(gh pr create --repo "$REPO" --base v4/main --head "$BRANCH" \
  --title "chore(sync): main -> v4/main @ ${MAIN_SHA:0:12}" --body "$BODY")"
PR_NUMBER="${PR_URL##*/}"
echo "Opened sync PR (ready for review): $PR_URL"

# Close older sync PRs, unless a person has committed to one.
while read -r NUMBER REF; do
  [ -n "$NUMBER" ] || continue
  HUMAN="$(git log --format=%ae "origin/$REF" --not "$MAIN_SHA" "$V4_SHA" | grep -vxF "$BOT_EMAIL" || true)"
  if [ -n "$HUMAN" ]; then
    echo "Leaving #$NUMBER open: it has commits that are not this workflow's."
    continue
  fi
  gh pr comment "$NUMBER" --repo "$REPO" --body "Superseded by #$PR_NUMBER."
  gh pr close "$NUMBER" --repo "$REPO"
done <<< "$OPEN_PRS"

gh api -X POST \
  "/repos/$REPO/actions/workflows/pr-commit-gate.yml/dispatches" \
  -f ref="$BRANCH" -f "inputs[pr_number]=$PR_NUMBER"
