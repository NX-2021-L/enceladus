"""
deploy_decide Lambda — Cognito-authenticated governance decisions for production deployments.

Handles approve/divert/revert actions on deployment_decision (ENC-DPL) records.
Part of the Generational Metabolism Framework (DOC-63420302EF65).

Routes:
  POST /api/v1/deploy/decide  — Execute a deployment decision (approve/divert/revert)

Auth: Cognito JWT only (human-operator actions). Internal API key is NOT accepted
for decide actions — this is a deliberate governance constraint ensuring only
io can authorize production deployments.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple

import boto3
from botocore.config import Config

from enceladus_shared.github_app_auth import (
    GitHubAppConfig,
    generate_app_jwt as _shared_generate_app_jwt,
    get_installation_token as _shared_get_installation_token,
    github_request as _shared_github_request,
)

try:  # ENC-TSK-U15: vendored to the function root by .build_extras
    import cookie_write_guard
except ImportError:  # repo checkout: the one source lives beside coordination_api
    sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "coordination_api"))
    import cookie_write_guard

try:
    import jwt
    _JWT_AVAILABLE = True
except Exception:  # noqa: BLE001
    import logging as _enc_lsn_020_logging
    _enc_lsn_020_logging.getLogger(__name__).exception(
        "PyJWT import failed at module load — Cognito auth and GitHub token vending will be disabled "
        "(ENC-LSN-020: usually a shared-layer .so ABI mismatch or missing requirements.txt)"
    )
    _JWT_AVAILABLE = False

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

DEPLOY_TABLE = os.environ.get("DEPLOY_TABLE", "devops-deployment-manager")
DEPLOY_REGION = os.environ.get("DEPLOY_REGION", "us-west-2")
COGNITO_USER_POOL_ID = os.environ.get("COGNITO_USER_POOL_ID", "")
COGNITO_CLIENT_ID = os.environ.get("COGNITO_CLIENT_ID", "")
CORS_ORIGIN = os.environ.get("CORS_ORIGIN", "https://enceladus.jreese.net")

# GitHub App config (for merge/retarget/close API calls)
GITHUB_APP_ID = os.environ.get("GITHUB_APP_ID", "")
GITHUB_INSTALLATION_ID = os.environ.get("GITHUB_INSTALLATION_ID", "")
GITHUB_PRIVATE_KEY_SECRET = os.environ.get(
    "GITHUB_PRIVATE_KEY_SECRET", "devops/github-app/private-key"
)
# ENC-TSK-T64-0B (BRD DOC-DAA271DB76AF 5.2, D-17): the ALLOWED_REPOS environment value is retired.
# The registry lets the webhook accept events from other registered repos, but the deploy gate
# handlers are live in both planes and served one repo. Accepting another repo must not run them for
# it, so the gate's own set stays this one repo until W4 names a registry mark for the gate. Nothing
# here reads the environment for it.
GATE_REPOS = ("NX-2021-L/enceladus",)


def _gate_repo_allowed(owner: str, repo_name: str) -> bool:
    """True when ``owner/repo_name`` is a repo the deploy gate serves (compared case-insensitively)."""
    return f"{owner}/{repo_name}".lower() in {r.lower() for r in GATE_REPOS}


GAMMA_INTEGRATION_BRANCH = os.environ.get("GAMMA_INTEGRATION_BRANCH", "v4/main")

# ENC-TSK-E57: Four-eyes enforcement for deploy approvals.
# When true, deploy_decide rejects approval if the Cognito user's email
# matches the PR author (self-approval). Defaults to false (warning only)
# until additional operators exist.
ENFORCE_FOUR_EYES = os.environ.get("ENFORCE_FOUR_EYES", "false").lower() == "true"

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# ---------------------------------------------------------------------------
# Caches
# ---------------------------------------------------------------------------

_ddb_client = None
_jwks_cache: Dict[str, Any] = {}
_jwks_fetched_at: float = 0

JWKS_TTL = 3600  # 1 hour

# ENC-TSK-O07 (ENC-ISS-621 C4): GitHub App JWT/installation-token minting +
# caching + 401/403 retry hardening lives in enceladus_shared.github_app_auth.
_GITHUB_APP_CONFIG = GitHubAppConfig(
    app_id=GITHUB_APP_ID,
    installation_id=GITHUB_INSTALLATION_ID,
    private_key_secret=GITHUB_PRIVATE_KEY_SECRET,
    region=DEPLOY_REGION,
)

# ---------------------------------------------------------------------------
# CORS / Response helpers
# ---------------------------------------------------------------------------

_CORS_HEADERS = {
    "Access-Control-Allow-Origin": CORS_ORIGIN,
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Cookie",
    "Access-Control-Allow-Credentials": "true",
    "Content-Type": "application/json",
}

_ERROR_CODE_MAP = {
    400: "INVALID_INPUT",
    401: "PERMISSION_DENIED",
    403: "PERMISSION_DENIED",
    404: "NOT_FOUND",
    415: "INVALID_INPUT",
    409: "CONFLICT",
    429: "RATE_LIMITED",
}


def _ok(body: dict) -> dict:
    body["success"] = True
    return {"statusCode": 200, "headers": _CORS_HEADERS, "body": json.dumps(body)}


def _error(status_code: int, message: str, **extra) -> dict:
    code = _ERROR_CODE_MAP.get(status_code, "INTERNAL_ERROR")
    retryable = extra.pop("retryable", status_code >= 500)
    body = {
        "success": False,
        "error": message,
        "error_envelope": {
            "code": code,
            "message": message,
            "retryable": retryable,
            "details": extra,
        },
    }
    body.update(extra)
    return {"statusCode": status_code, "headers": _CORS_HEADERS, "body": json.dumps(body)}


def _write_origins() -> set:
    """Origins that may write on a cookie session (ENC-TSK-U15)."""
    return cookie_write_guard.allowed_origins(
        CORS_ORIGIN, os.environ.get("APP_BASE_URL"), os.environ.get("HUB_SHELL_ORIGINS"))


def _options() -> dict:
    return {"statusCode": 204, "headers": _CORS_HEADERS, "body": ""}


# ---------------------------------------------------------------------------
# DynamoDB helpers
# ---------------------------------------------------------------------------


def _get_ddb():
    global _ddb_client
    if _ddb_client is None:
        _ddb_client = boto3.client(
            "dynamodb",
            region_name=DEPLOY_REGION,
            config=Config(retries={"max_attempts": 3, "mode": "standard"}),
        )
    return _ddb_client


def _get_decision(project_id: str, record_id: str) -> Optional[Dict]:
    """Read a deployment_decision record from DynamoDB."""
    resp = _get_ddb().get_item(
        TableName=DEPLOY_TABLE,
        Key={
            "project_id": {"S": project_id},
            "record_id": {"S": record_id},
        },
    )
    item = resp.get("Item")
    if not item:
        return None
    return _unmarshal(item)


def _update_decision(
    project_id: str,
    record_id: str,
    status: str,
    final_target: str,
    decided_by: str,
    decision_reason: str = "",
    approval_token: str = "",
    decided_by_email: str = "",
) -> Dict:
    """Update a deployment_decision record with the decision."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    expr_names = {
        "#s": "status",
        "#ft": "final_target",
        "#db": "decided_by",
        "#da": "decided_at",
        "#ua": "updated_at",
        "#ws": "write_source",
    }
    expr_values = {
        ":s": {"S": status},
        ":ft": {"S": final_target},
        ":db": {"S": decided_by},
        ":da": {"S": now},
        ":ua": {"S": now},
        ":ws": {"S": "mutation_api"},
    }
    update_expr = "SET #s = :s, #ft = :ft, #db = :db, #da = :da, #ua = :ua, #ws = :ws"

    if decision_reason:
        expr_names["#dr"] = "decision_reason"
        expr_values[":dr"] = {"S": decision_reason}
        update_expr += ", #dr = :dr"

    # ENC-TSK-E57: Store approval token and email on the DPL record
    if approval_token:
        expr_names["#at"] = "approval_token"
        expr_values[":at"] = {"S": approval_token}
        update_expr += ", #at = :at"

    if decided_by_email:
        expr_names["#dbe"] = "decided_by_email"
        expr_values[":dbe"] = {"S": decided_by_email}
        update_expr += ", #dbe = :dbe"

    resp = _get_ddb().update_item(
        TableName=DEPLOY_TABLE,
        Key={
            "project_id": {"S": project_id},
            "record_id": {"S": record_id},
        },
        UpdateExpression=update_expr,
        ExpressionAttributeNames=expr_names,
        ExpressionAttributeValues=expr_values,
        ConditionExpression="attribute_exists(project_id)",
        ReturnValues="ALL_NEW",
    )
    return _unmarshal(resp.get("Attributes", {}))


def _unmarshal(item: Dict) -> Dict:
    """Simple DynamoDB item unmarshaller."""
    result = {}
    for k, v in item.items():
        if "S" in v:
            result[k] = v["S"]
        elif "N" in v:
            result[k] = int(v["N"]) if "." not in v["N"] else float(v["N"])
        elif "BOOL" in v:
            result[k] = v["BOOL"]
        elif "NULL" in v:
            result[k] = None
        elif "SS" in v:
            result[k] = list(v["SS"])
        elif "L" in v:
            result[k] = [_unmarshal_value(i) for i in v["L"]]
        elif "M" in v:
            result[k] = _unmarshal(v["M"])
    return result


def _unmarshal_value(v: Dict) -> Any:
    if "S" in v:
        return v["S"]
    if "N" in v:
        return int(v["N"]) if "." not in v["N"] else float(v["N"])
    if "BOOL" in v:
        return v["BOOL"]
    if "NULL" in v:
        return None
    if "M" in v:
        return _unmarshal(v["M"])
    if "L" in v:
        return [_unmarshal_value(i) for i in v["L"]]
    return str(v)


# ---------------------------------------------------------------------------
# Cognito JWT validation
# ---------------------------------------------------------------------------


def _get_jwks() -> Dict:
    global _jwks_cache, _jwks_fetched_at
    now = time.time()
    if _jwks_cache and (now - _jwks_fetched_at) < JWKS_TTL:
        return _jwks_cache

    region = COGNITO_USER_POOL_ID.split("_")[0] if "_" in COGNITO_USER_POOL_ID else "us-east-1"
    url = f"https://cognito-idp.{region}.amazonaws.com/{COGNITO_USER_POOL_ID}/.well-known/jwks.json"
    req = urllib.request.Request(url)
    with urllib.request.urlopen(req, timeout=5) as resp:
        _jwks_cache = json.loads(resp.read().decode())
    _jwks_fetched_at = now
    return _jwks_cache


def _validate_cognito_token(event: Dict) -> Optional[Dict]:
    """Validate Cognito JWT from cookie. Returns claims dict or None."""
    if not _JWT_AVAILABLE:
        return None
    token = _extract_token(event)
    if not token:
        return None

    try:
        jwks = _get_jwks()
        header = jwt.get_unverified_header(token)
        kid = header.get("kid")

        key_data = None
        for k in jwks.get("keys", []):
            if k.get("kid") == kid:
                key_data = k
                break
        if not key_data:
            logger.warning("No matching JWK kid found")
            return None

        public_key = jwt.algorithms.RSAAlgorithm.from_jwk(key_data)
        claims = jwt.decode(
            token,
            public_key,
            algorithms=["RS256"],
            audience=COGNITO_CLIENT_ID,
            options={"verify_exp": True},
        )
        return claims
    except jwt.ExpiredSignatureError:
        logger.info("Cognito token expired")
        return None
    except Exception as e:
        logger.warning(f"Cognito token validation failed: {e}")
        return None


def _extract_token(event: Dict) -> Optional[str]:
    """Extract enceladus_id_token from Cookie header."""
    cookies = event.get("cookies", [])
    if not cookies:
        cookie_header = ""
        headers = event.get("headers", {})
        for k, v in headers.items():
            if k.lower() == "cookie":
                cookie_header = v
                break
        if cookie_header:
            cookies = [c.strip() for c in cookie_header.split(";")]

    for c in cookies:
        if c.startswith("enceladus_id_token="):
            return c.split("=", 1)[1]
    return None


# ---------------------------------------------------------------------------
# GitHub App authentication
# ---------------------------------------------------------------------------


# ENC-TSK-O07 (ENC-ISS-621 C4): minting/caching/retry hardening now lives in
# enceladus_shared.github_app_auth. These wrappers keep the local call
# signatures call sites already use.


def _generate_app_jwt() -> str:
    return _shared_generate_app_jwt(_GITHUB_APP_CONFIG)


def _get_installation_token() -> str:
    return _shared_get_installation_token(_GITHUB_APP_CONFIG)


def _github_api(
    method: str, path: str, body: Optional[Dict] = None
) -> Tuple[int, Dict]:
    """Call GitHub REST API with installation token auth.

    Re-mints the token and retries once on a 401/403 past the 60s token-age
    floor (enceladus_shared.github_app_auth.github_request).
    """
    return _shared_github_request(_GITHUB_APP_CONFIG, method, path, body=body, timeout=15)


# ---------------------------------------------------------------------------
# Decision handlers
# ---------------------------------------------------------------------------


def _handle_approve(decision: Dict, user_sub: str, reason: str, user_email: str = "") -> dict:
    """Approve a deployment — merge the PR via GitHub API."""
    pr_number = decision.get("github_pr_number")
    repo = decision.get("github_repo", "NX-2021-L/enceladus")
    owner, repo_name = repo.split("/", 1) if "/" in repo else ("NX-2021-L", repo)

    if not _gate_repo_allowed(owner, repo_name):
        return _error(403, f"Repository {owner}/{repo_name} is not served by the deploy gate")

    # ENC-TSK-E57 AC9: Four-eyes enforcement — detect self-approval
    pr_author = decision.get("pr_author", "")
    if user_email and pr_author and user_email.lower() == pr_author.lower():
        if ENFORCE_FOUR_EYES:
            return _error(
                403,
                f"Self-approval blocked: {user_email} authored PR #{pr_number} and cannot also approve it.",
                four_eyes_violation=True,
                pr_author=pr_author,
                decided_by_email=user_email,
            )
        logger.warning(
            f"Self-approval detected: {user_email} authored and approved PR #{pr_number}. "
            f"ENFORCE_FOUR_EYES is disabled — logging only."
        )

    # Merge the PR
    status, gh_resp = _github_api(
        "PUT",
        f"/repos/{owner}/{repo_name}/pulls/{pr_number}/merge",
        {"merge_method": "merge"},
    )

    if status not in (200, 201):
        msg = gh_resp.get("message", "Unknown GitHub error")
        logger.error(f"GitHub merge failed for PR #{pr_number}: {status} {msg}")
        return _error(
            502,
            f"GitHub merge failed: {msg}",
            github_status=status,
            github_response=gh_resp,
        )

    # ENC-TSK-E57 AC4: Generate Deploy Approval Token (DAT)
    dat = f"DAT-{uuid.uuid4().hex}"
    logger.info(f"Generated approval token {dat} for PR #{pr_number}")

    # Update DynamoDB record
    updated = _update_decision(
        project_id=decision["project_id"],
        record_id=decision["record_id"],
        status="approved",
        final_target="prod",
        decided_by=user_sub,
        decision_reason=reason,
        approval_token=dat,
        decided_by_email=user_email,
    )

    logger.info(f"PR #{pr_number} approved and merged by {user_sub}")
    return _ok({
        "action": "approve",
        "pr_number": pr_number,
        "merged": True,
        "merge_sha": gh_resp.get("sha", ""),
        "approval_token": dat,
        "decision": updated,
    })


def _handle_divert(decision: Dict, user_sub: str, reason: str) -> dict:
    """Divert a deployment — retarget PR base branch to gamma integration branch."""
    pr_number = decision.get("github_pr_number")
    repo = decision.get("github_repo", "NX-2021-L/enceladus")
    owner, repo_name = repo.split("/", 1) if "/" in repo else ("NX-2021-L", repo)

    if not _gate_repo_allowed(owner, repo_name):
        return _error(403, f"Repository {owner}/{repo_name} is not served by the deploy gate")

    # Retarget PR base branch to gamma integration branch
    status, gh_resp = _github_api(
        "PATCH",
        f"/repos/{owner}/{repo_name}/pulls/{pr_number}",
        {"base": GAMMA_INTEGRATION_BRANCH},
    )

    if status not in (200, 201):
        msg = gh_resp.get("message", "Unknown GitHub error")
        logger.error(f"GitHub retarget failed for PR #{pr_number}: {status} {msg}")
        return _error(
            502,
            f"GitHub retarget failed: {msg}",
            github_status=status,
            github_response=gh_resp,
        )

    # Add comment explaining the diversion
    comment_body = (
        f"**Deployment diverted to gamma** by {user_sub} via Enceladus Deployment Manager.\n\n"
        f"This PR has been retargeted from `main` to `{GAMMA_INTEGRATION_BRANCH}`.\n"
    )
    if reason:
        comment_body += f"\n**Reason:** {reason}\n"

    _github_api(
        "POST",
        f"/repos/{owner}/{repo_name}/issues/{pr_number}/comments",
        {"body": comment_body},
    )

    # Update DynamoDB record
    updated = _update_decision(
        project_id=decision["project_id"],
        record_id=decision["record_id"],
        status="diverted",
        final_target="gamma",
        decided_by=user_sub,
        decision_reason=reason,
    )

    logger.info(f"PR #{pr_number} diverted to {GAMMA_INTEGRATION_BRANCH} by {user_sub}")
    return _ok({
        "action": "divert",
        "pr_number": pr_number,
        "new_base": GAMMA_INTEGRATION_BRANCH,
        "decision": updated,
    })


def _handle_revert(decision: Dict, user_sub: str, reason: str) -> dict:
    """Revert a deployment — close the PR without merging."""
    pr_number = decision.get("github_pr_number")
    repo = decision.get("github_repo", "NX-2021-L/enceladus")
    owner, repo_name = repo.split("/", 1) if "/" in repo else ("NX-2021-L", repo)

    if not reason:
        return _error(400, "Revert requires a reason (decision_reason field)")

    if not _gate_repo_allowed(owner, repo_name):
        return _error(403, f"Repository {owner}/{repo_name} is not served by the deploy gate")

    # Add closing comment with reason
    comment_body = (
        f"**Deployment reverted** by {user_sub} via Enceladus Deployment Manager.\n\n"
        f"**Reason:** {reason}\n\n"
        f"The PR branch is preserved for future rework."
    )
    _github_api(
        "POST",
        f"/repos/{owner}/{repo_name}/issues/{pr_number}/comments",
        {"body": comment_body},
    )

    # Close the PR
    status, gh_resp = _github_api(
        "PATCH",
        f"/repos/{owner}/{repo_name}/pulls/{pr_number}",
        {"state": "closed"},
    )

    if status not in (200, 201):
        msg = gh_resp.get("message", "Unknown GitHub error")
        logger.error(f"GitHub close failed for PR #{pr_number}: {status} {msg}")
        return _error(
            502,
            f"GitHub close failed: {msg}",
            github_status=status,
            github_response=gh_resp,
        )

    # Update DynamoDB record
    updated = _update_decision(
        project_id=decision["project_id"],
        record_id=decision["record_id"],
        status="reverted",
        final_target="blocked",
        decided_by=user_sub,
        decision_reason=reason,
    )

    logger.info(f"PR #{pr_number} reverted (closed) by {user_sub}: {reason}")
    return _ok({
        "action": "revert",
        "pr_number": pr_number,
        "closed": True,
        "decision": updated,
    })


# ---------------------------------------------------------------------------
# Route patterns
# ---------------------------------------------------------------------------

_DECIDE_PATTERN = re.compile(r"^(?:/api/v1)?/deploy/decide$")
_OPTIONS_PATTERN = re.compile(r"^(?:/api/v1)?/deploy/")

# ---------------------------------------------------------------------------
# Handler
# ---------------------------------------------------------------------------


def lambda_handler(event: Dict[str, Any], context: Any) -> Dict:
    """Main entry point for deploy_decide Lambda."""
    method = event.get("requestContext", {}).get("http", {}).get("method", "").upper()
    raw_path = event.get("rawPath", event.get("path", ""))

    # CORS preflight
    if method == "OPTIONS":
        return _options()

    # Only POST /deploy/decide is supported
    if not _DECIDE_PATTERN.search(raw_path):
        return _error(404, f"Route not found: {method} {raw_path}")

    if method != "POST":
        return _error(405, f"Method {method} not allowed. Use POST.")

    # -----------------------------------------------------------------------
    # Auth: Cognito ONLY — no internal API key path
    # -----------------------------------------------------------------------
    claims = _validate_cognito_token(event)
    if not claims:
        return _error(
            401,
            "Cognito authentication required. Deploy decisions are human-only actions.",
        )

    # ENC-TSK-U15 / ENC-ISS-963: the session cookie is this route's only credential, so every
    # authenticated POST must show it was not forged by another site.
    refused = cookie_write_guard.check(method, event.get("headers"), _write_origins(), True)
    if refused is not None:
        logger.warning("cookie write refused method=%s reason=%s", method, refused[1])
        return _error(refused[0], refused[2], reason=refused[1])

    user_sub = claims.get("sub", "unknown")
    user_email = claims.get("email", user_sub)

    # -----------------------------------------------------------------------
    # Parse request body
    # -----------------------------------------------------------------------
    try:
        body = json.loads(event.get("body", "{}"))
    except json.JSONDecodeError:
        return _error(400, "Invalid JSON in request body")

    action = body.get("action", "").lower()
    if action not in ("approve", "divert", "revert"):
        return _error(
            400,
            f"Invalid action: '{action}'. Must be 'approve', 'divert', or 'revert'.",
            allowed_actions=["approve", "divert", "revert"],
        )

    pr_number = body.get("pr_number")
    if not pr_number:
        return _error(
            400,
            "pr_number is required",
            required_fields=["pr_number", "action"],
            allowed_actions=["approve", "divert", "revert"],
            dpl_record_id_format="ENC-DPL-{3-char base-36 sequence}",
            example_fix={
                "tool": "deploy.decide",
                "arguments": {
                    "pr_number": "<github-pr-number>",
                    "action": "approve",
                },
            },
        )

    project_id = body.get("project_id", "enceladus")
    reason = body.get("decision_reason", "")

    # -----------------------------------------------------------------------
    # Look up the deployment_decision record
    # -----------------------------------------------------------------------
    record_id = f"decision#ENC-DPL-{pr_number}"
    decision = _get_decision(project_id, record_id)

    if not decision:
        return _error(
            404,
            f"No deployment decision found for PR #{pr_number}",
            pr_number=pr_number,
            record_id=record_id,
            dpl_ddb_key_schema="PK=enceladus, SK=dpl#ENC-DPL-{seq}",
        )

    current_status = decision.get("status", "")
    approval_token = decision.get("approval_token", "")
    # ENC-ISS-248: Accept {pending_approval, deploying, failed} for 'approve'
    # action when no approval_token has been issued yet. This is the recovery
    # path for pre-deploy gate failures that left the DPL deployed-ish with no
    # DAT, previously requiring IAM escalation to unstick. Other actions and
    # other statuses still require pending_approval.
    recoverable_for_approve = (
        action == "approve"
        and not approval_token
        and current_status in ("pending_approval", "deploying", "failed")
    )
    if current_status != "pending_approval" and not recoverable_for_approve:
        return _error(
            409,
            f"Decision for PR #{pr_number} is in status '{current_status}', not 'pending_approval'",
            current_status=current_status,
            required_status="pending_approval",
            pr_number=pr_number,
            dpl_ddb_key_schema="PK=enceladus, SK=dpl#ENC-DPL-{seq}",
        )

    # -----------------------------------------------------------------------
    # Execute the decision
    # -----------------------------------------------------------------------
    logger.info(
        f"Executing {action} on PR #{pr_number} by {user_email} (sub={user_sub})"
    )

    if action == "approve":
        return _handle_approve(decision, user_sub, reason, user_email=user_email)
    elif action == "divert":
        return _handle_divert(decision, user_sub, reason)
    elif action == "revert":
        return _handle_revert(decision, user_sub, reason)

    # Should never reach here
    return _error(500, "Unexpected action routing failure")
