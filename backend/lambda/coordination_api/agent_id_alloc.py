"""agent_id_alloc.py — Server-side identity minting for ENC-SES / ENC-AGT (ENC-TSK-I37).

Agent ID v3 (ENC-FTR-117). Allocates two governed identity primitives on the existing
v3 stack, fronted by coordination_api (no new service — DOC-BADA8D801099 §4 Track A):

  * ENC-SES-NNN — the session. Unique, ephemeral, monotonic single-assignment: a session
    id minted once is never reissued (sessions retire, they do not recycle). Persisted to
    the session-allocation store (AGENT_SESSIONS_TABLE), keyed by ``session_id``.
  * ENC-AGT-NNN — the agent type. A durable directory entry for one surface-and-model
    tuple. Persisted to the agent-type directory (AGENT_TYPES_TABLE), keyed by
    ``agent_type_id``.

This module REUSES tracker_mutation's minting discipline (the same pattern already present
in lambda_function.py:_next_tracker_sequence): server-only allocation, a monotonic atomic
counter (DynamoDB UpdateItem ``if_not_exists(next_num,:seed) + :one``), format-enforced
base-36 ids, and a forbidden-field guard so callers can NEVER supply an id (ENC-TSK-B99 /
ENC-ISS-132). It does NOT import tracker_mutation (separate Lambda package) — the discipline
is replicated.

BUILD-ONCE GATE (DOC-05C45B438FC1). The persisted item shapes below are deliberately
VALUE-IDENTICAL to the intended v4 node property sets so that v4 promotion is a backfill,
not a reshape (ENC-TSK-I37 AC#3, elevated to a binding release gate):

    SES node properties:  agent_type_id, parent_session_id, runtime, created_at,
                          claimed_at, status        (key: session_id = ENC-SES-NNN)
    AGT node properties:  surface, model, cost_tier, status, usage_count
                                                     (key: agent_type_id = ENC-AGT-NNN)

The ENC-SES / ENC-AGT id-spaces are minted identically in v3 and v4 (``encode_seq`` is the
canonical encoder both tracks share). At v4 cutover, v4 reads and backfills these same
rows; node selection filters out the reserved ``counter#`` sentinel rows.

Scope (ENC-TSK-I37): provisioning + minting primitives only. The ``coordination(action=
agent.*)`` MCP surface is ENC-TSK-I38; the checkout active_agent_session_id value-swap is
ENC-TSK-I40. The allocator is dormant until I38 wires an invocation path.
"""
from __future__ import annotations

import datetime as dt
import hmac
import json
import re
import uuid
from typing import Any, Dict, List, Mapping, Optional

from botocore.exceptions import BotoCoreError, ClientError

from config import (
    AGENT_CREDENTIALS_TABLE,
    AGENT_SESSIONS_IDLE_THRESHOLD_SECONDS,
    AGENT_SESSIONS_TABLE,
    AGENT_SESSIONS_UNCLAIM_TTL_MINUTES,
    AGENT_TYPES_TABLE,
    CHECKOUT_TOKENS_TABLE,
    PROJECTS_TABLE,
    TRACKER_TABLE,
    logger,
)
from aws_clients import _get_ddb
from serialization import _deserialize, _now_z, _serialize

# Shared timestamp format — identical to serialization._now_z(); session timestamps
# (created_at / claimed_at) are written with this format, so the idle-sweep renders its
# cutoff the same way and compares lexicographically (a correct chronological compare).
_TS_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

__all__ = [
    "SESSION_ID_PREFIX",
    "AGENT_TYPE_ID_PREFIX",
    "SESSION_STATUSES",
    "AGENT_TYPE_STATUSES",
    "CREDENTIAL_STATUSES",
    "CREDENTIAL_ID_PREFIX",
    "SESSION_NODE_PROPERTIES",
    "AGENT_TYPE_NODE_PROPERTIES",
    "CREDENTIAL_NODE_PROPERTIES",
    "encode_seq",
    "mint_session_id",
    "mint_agent_type_id",
    "mint_credential_id",
    "get_session",
    "get_agent_type",
    "get_credential",
    "claim_session",
    "retire_session",
    "retire_session_with_checkout_release",
    "SessionHoldsTasks",
    "SCI_PREFIX",
    "SCI_TTL_SECONDS",
    "mint_sci",
    "revoke_sci_for_session",
    "public_session",
    "redact_sci",
    "issue_credential",
    "rotate_credential",
    "revoke_credential",
    "sweep_idle_sessions",
    "sweep_unclaimed_sessions",
    "release_checkouts_for_retired_sessions",
    "list_sessions",
    "list_agent_types",
    "list_credentials",
    "find_agent_type",
    "canonicalize_agent_type_fields",
    "canonicalize_surface",
    "canonicalize_model",
    "canonicalize_runtime",
    "IdAllocationError",
    "CallerSuppliedIdError",
]

# ---------------------------------------------------------------------------
# Format constants — the shared v3/v4 id-space (the migration seam)
# ---------------------------------------------------------------------------
SESSION_ID_PREFIX = "ENC-SES"
AGENT_TYPE_ID_PREFIX = "ENC-AGT"
# ENC-TSK-J04 / ENC-FTR-074 Ph3: credential ids are opaque uuid4 hex (CRED-<32hex>).
# Unlike ENC-SES/ENC-AGT (monotonic, human-legible, directory-ordered), a credential id
# is a secret-adjacent handle whose value must not encode issuance order — so it is minted
# from uuid4, not the shared base-36 counter. Still server-only (forbidden-field guarded).
CREDENTIAL_ID_PREFIX = "CRED"

# Reserved partition-key sentinels for the per-table monotonic counters. These rows
# coexist with node rows in the same table (tracker_mutation discipline) and are excluded
# from v4 node backfill by filtering keys that begin with "counter#".
_SESSION_COUNTER_KEY = "counter#ENC-SES"
_AGENT_TYPE_COUNTER_KEY = "counter#ENC-AGT"

_SEQ_MIN_WIDTH = 3
_BASE36_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_MINT_MAX_ATTEMPTS = 8

# Status vocabularies. SES lifecycle: allocated -> claimed -> retired (pre-allocate/claim
# flow); a self-allocated session is minted directly as claimed. AGT lifecycle: active ->
# deprecated (when a model is superseded). v4 inherits these vocabularies verbatim.
SESSION_STATUSES = ("allocated", "claimed", "retired")
AGENT_TYPE_STATUSES = ("active", "deprecated")
# CRED lifecycle: active -> revoked (terminal). Rotation issues a NEW active credential
# whose rotated_from points at the parent; the parent is then revoked (reason='rotated').
CREDENTIAL_STATUSES = ("active", "revoked")

# The exact persisted property sets (excluding the partition key). Kept as module
# constants so tests and v4 backfill can assert value-identity against them.
SESSION_NODE_PROPERTIES = (
    "agent_type_id",
    "parent_session_id",
    "runtime",
    "created_at",
    "claimed_at",
    "status",
)
AGENT_TYPE_NODE_PROPERTIES = (
    "surface",
    "model",
    "cost_tier",
    "status",
    "usage_count",
)
# CRED node properties (excluding the partition key credential_id). Value-identical to the
# intended :AgentCredential Neo4j node shape (graph_sync AGENT_NODE_PROPERTIES).
CREDENTIAL_NODE_PROPERTIES = (
    "agent_identity_id",
    "issued_at",
    "status",
    "revoked_at",
    "revoked_reason",
    "rotated_from",
)


class IdAllocationError(RuntimeError):
    """Raised when an id could not be allocated (counter or put failure after retries)."""


class CallerSuppliedIdError(ValueError):
    """Raised when a caller attempts to supply an identity id (ENC-TSK-B99 boundary)."""


# ---------------------------------------------------------------------------
# Encoding — clean, monotonic, unbounded base-36 (ENC-FTR-056 discipline)
# ---------------------------------------------------------------------------
def encode_seq(counter: int) -> str:
    """Encode a positive counter into the canonical base-36 sequence string.

    Zero-padded to a minimum of 3 chars (``1`` -> ``001``); grows beyond 3 chars naturally
    past ``ZZZ`` (46655 -> ``1000``). Order-preserving and a bijection from counter to
    string, so the counter's monotonic single-assignment carries to the id. This is the
    canonical encoder shared by v3 and v4 — do not fork it.
    """
    if not isinstance(counter, int) or isinstance(counter, bool):
        raise ValueError(f"counter must be an int, got {type(counter).__name__}")
    if counter < 1:
        raise ValueError(f"counter must be >= 1, got {counter}")
    digits = ""
    value = counter
    while value:
        value, remainder = divmod(value, 36)
        digits = _BASE36_ALPHABET[remainder] + digits
    return digits.rjust(_SEQ_MIN_WIDTH, "0")


# ---------------------------------------------------------------------------
# Forbidden-field guard — callers never supply an id (ENC-TSK-B99 / ENC-ISS-132)
# ---------------------------------------------------------------------------
def _assert_no_caller_id(payload: Optional[Mapping[str, Any]], id_field: str) -> None:
    """Reject any caller-supplied identity id. Mirrors tracker_mutation's reserved-field
    guard (lambda_function.py:2032): record IDs are generated server-side only."""
    if payload and payload.get(id_field):
        raise CallerSuppliedIdError(
            f"Field '{id_field}' must not be provided — identity ids are minted "
            f"server-side (ENC-TSK-B99)."
        )


# ---------------------------------------------------------------------------
# Monotonic atomic counter (DynamoDB UpdateItem ADD discipline)
# ---------------------------------------------------------------------------
def _next_seq(table_name: str, key_attr: str, counter_key: str) -> int:
    """Atomically allocate the next sequence number for an id-space.

    The counter row is keyed by a reserved ``counter#`` sentinel in the same table as the
    nodes (tracker_mutation pattern). ``if_not_exists(next_num, :zero) + :one`` makes the
    first allocation 1 and every subsequent allocation strictly greater — the row is never
    decremented and ids are never reissued (monotonic single-assignment).
    """
    ddb = _get_ddb()
    try:
        resp = ddb.update_item(
            TableName=table_name,
            Key={key_attr: _serialize(counter_key)},
            UpdateExpression=(
                "SET next_num = if_not_exists(next_num, :zero) + :one, "
                "record_kind = if_not_exists(record_kind, :kind), "
                "updated_at = :now"
            ),
            ExpressionAttributeValues={
                ":zero": _serialize(0),
                ":one": _serialize(1),
                ":kind": _serialize("counter"),
                ":now": _serialize(_now_z()),
            },
            ReturnValues="UPDATED_NEW",
        )
    except (BotoCoreError, ClientError) as exc:
        raise IdAllocationError(f"Failed allocating sequence on {table_name}: {exc}") from exc

    try:
        return int(resp["Attributes"]["next_num"]["N"])
    except (KeyError, TypeError, ValueError) as exc:
        raise IdAllocationError(
            f"Counter on {table_name} returned no usable next_num: {resp!r}"
        ) from exc


def _put_node(table_name: str, key_attr: str, item: Dict[str, Any]) -> None:
    """Conditional put guarding against overwriting an existing node row."""
    _get_ddb().put_item(
        TableName=table_name,
        Item={k: _serialize(v) for k, v in item.items()},
        ConditionExpression=f"attribute_not_exists({key_attr})",
    )


# ---------------------------------------------------------------------------
# Session minting — ENC-SES-NNN
# ---------------------------------------------------------------------------
def mint_session_id(
    *,
    agent_type_id: str,
    runtime: str,
    parent_session_id: str = "root",
    status: str = "allocated",
    claimed_at: str = "",
    credential_id: str = "",
    increment_usage: bool = False,
    caller_payload: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Mint a server-allocated ENC-SES-NNN and persist the session node. Returns the
    persisted item (including the minted ``session_id``). The caller never supplies the id.

    ``status`` defaults to ``allocated`` (the pre-allocate/claim flow for a dispatched
    session); pass ``claimed`` for a self-allocating root/ad-hoc session, in which case
    ``claimed_at`` defaults to mint time.

    ``credential_id`` (ENC-TSK-J04) optionally binds the session to the ENC-CRED it
    authenticated with. It is written ONLY when provided, so the frozen value-identity
    shape (``SESSION_NODE_PROPERTIES``) is preserved for the credential-less path; the
    revoke cascade (``revoke_credential``) reaps sessions carrying a bound credential_id.

    ``increment_usage`` (ENC-TSK-R81-0H / ENC-FTR-146 AC-6) makes the mint a two-item
    TransactWriteItems: the session Put plus ``ADD usage_count 1`` on the ACTIVE agent-type
    row, so the counter moves if and only if the session row is written (a rejected or
    raced register never increments).
    """
    _assert_no_caller_id(caller_payload, "session_id")
    if status not in SESSION_STATUSES:
        raise ValueError(f"status must be one of {SESSION_STATUSES}, got {status!r}")
    if not agent_type_id:
        raise ValueError("agent_type_id is required to mint a session")

    # ENC-TSK-J43: when a session is bound to a credential, that credential must exist and
    # be active at mint time. Binding to a missing/revoked credential is rejected so the
    # revoke cascade's invariant holds (a live session's bound credential is always live).
    if credential_id:
        bound = get_credential(credential_id)
        if bound is None:
            raise ValueError(f"credential_id {credential_id!r} not found")
        if bound.get("status") != "active":
            raise ValueError(
                f"credential_id {credential_id!r} is not active "
                f"(status={bound.get('status')!r})"
            )

    now = _now_z()
    resolved_claimed_at = claimed_at or (now if status == "claimed" else "")

    last_exc: Optional[Exception] = None
    for _ in range(_MINT_MAX_ATTEMPTS):
        seq = _next_seq(AGENT_SESSIONS_TABLE, "session_id", _SESSION_COUNTER_KEY)
        session_id = f"{SESSION_ID_PREFIX}-{encode_seq(seq)}"
        item: Dict[str, Any] = {
            "session_id": session_id,
            "agent_type_id": agent_type_id,
            "parent_session_id": parent_session_id or "root",
            "runtime": runtime,
            "created_at": now,
            "claimed_at": resolved_claimed_at,
            "status": status,
        }
        if credential_id:
            item["credential_id"] = credential_id
        try:
            if increment_usage:
                _put_session_and_increment_usage(item, agent_type_id)
            else:
                _put_node(AGENT_SESSIONS_TABLE, "session_id", item)
            logger.info("[INFO] Minted session id %s (agent_type=%s)", session_id, agent_type_id)
            return item
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                last_exc = exc
                continue  # extraordinarily rare: counter raced an out-of-band write — retry
            raise
    raise IdAllocationError(
        f"Failed minting session id after {_MINT_MAX_ATTEMPTS} attempts: {last_exc}"
    )


def usage_increment_update(agent_type_id: str) -> Dict[str, Any]:
    """TransactWriteItems ``Update`` that ADDs 1 to ``usage_count`` on an ACTIVE agent-type row.

    ``status`` is aliased through ExpressionAttributeNames (ENC-TSK-P89: reserved-word /
    path collisions in UpdateExpression). ``ADD`` creates the attribute at 1 when absent.
    """
    return {
        "TableName": AGENT_TYPES_TABLE,
        "Key": {"agent_type_id": _serialize(agent_type_id)},
        "UpdateExpression": "ADD #uc :one",
        "ConditionExpression": "attribute_exists(agent_type_id) AND #st = :active",
        "ExpressionAttributeNames": {"#uc": "usage_count", "#st": "status"},
        "ExpressionAttributeValues": {":one": _serialize(1), ":active": _serialize("active")},
    }


def _put_session_and_increment_usage(item: Dict[str, Any], agent_type_id: str) -> None:
    """Atomically write the session node and bump the agent type's usage_count.

    Raises ClientError(ConditionalCheckFailedException) when the SESSION id collided (the
    mint loop retries) and ValueError when the agent-type row is missing/inactive.
    """
    try:
        _get_ddb().transact_write_items(TransactItems=[
            {"Put": {
                "TableName": AGENT_SESSIONS_TABLE,
                "Item": {k: _serialize(v) for k, v in item.items()},
                "ConditionExpression": "attribute_not_exists(session_id)",
            }},
            {"Update": usage_increment_update(agent_type_id)},
        ])
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "TransactionCanceledException":
            reasons = exc.response.get("CancellationReasons") or []
            codes = [(r or {}).get("Code") for r in reasons]
            if len(codes) > 1 and codes[1] == "ConditionalCheckFailed":
                raise ValueError(
                    f"agent_type_id {agent_type_id!r} is not an active agent type; "
                    "session not minted, usage_count unchanged"
                ) from exc
            if codes and codes[0] == "ConditionalCheckFailed":
                raise ClientError(
                    {"Error": {"Code": "ConditionalCheckFailedException", "Message": "session id collision"}},
                    "TransactWriteItems",
                ) from exc
        raise


# ---------------------------------------------------------------------------
# Agent-type minting — ENC-AGT-NNN
# ---------------------------------------------------------------------------
def mint_agent_type_id(
    *,
    surface: str,
    model: str,
    cost_tier: str,
    status: str = "active",
    usage_count: int = 0,
    caller_payload: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Mint a server-allocated ENC-AGT-NNN and persist the agent-type directory node.
    Returns the persisted item (including the minted ``agent_type_id``). The caller never
    supplies the id."""
    _assert_no_caller_id(caller_payload, "agent_type_id")
    if status not in AGENT_TYPE_STATUSES:
        raise ValueError(f"status must be one of {AGENT_TYPE_STATUSES}, got {status!r}")
    if not (surface and model and cost_tier):
        raise ValueError("surface, model, and cost_tier are required to mint an agent type")
    if not isinstance(usage_count, int) or isinstance(usage_count, bool) or usage_count < 0:
        raise ValueError(f"usage_count must be a non-negative int, got {usage_count!r}")

    last_exc: Optional[Exception] = None
    for _ in range(_MINT_MAX_ATTEMPTS):
        seq = _next_seq(AGENT_TYPES_TABLE, "agent_type_id", _AGENT_TYPE_COUNTER_KEY)
        agent_type_id = f"{AGENT_TYPE_ID_PREFIX}-{encode_seq(seq)}"
        item: Dict[str, Any] = {
            "agent_type_id": agent_type_id,
            "surface": surface,
            "model": model,
            "cost_tier": cost_tier,
            "status": status,
            "usage_count": usage_count,
        }
        try:
            _put_node(AGENT_TYPES_TABLE, "agent_type_id", item)
            logger.info("[INFO] Minted agent type id %s (%s / %s)", agent_type_id, surface, model)
            return item
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                last_exc = exc
                continue
            raise
    raise IdAllocationError(
        f"Failed minting agent type id after {_MINT_MAX_ATTEMPTS} attempts: {last_exc}"
    )


# ---------------------------------------------------------------------------
# Read helpers (server-side verification; full agent.list surface is ENC-TSK-I38)
# ---------------------------------------------------------------------------
def get_session(session_id: str) -> Optional[Dict[str, Any]]:
    """Return the session node for ``session_id``, or None if absent."""
    raw = _get_ddb().get_item(
        TableName=AGENT_SESSIONS_TABLE,
        Key={"session_id": _serialize(session_id)},
        ConsistentRead=True,
    ).get("Item")
    return _deserialize(raw) if raw else None


def get_agent_type(agent_type_id: str) -> Optional[Dict[str, Any]]:
    """Return the agent-type node for ``agent_type_id``, or None if absent."""
    raw = _get_ddb().get_item(
        TableName=AGENT_TYPES_TABLE,
        Key={"agent_type_id": _serialize(agent_type_id)},
        ConsistentRead=True,
    ).get("Item")
    return _deserialize(raw) if raw else None


# ---------------------------------------------------------------------------
# Session lifecycle mutations — ENC-TSK-I38
# ---------------------------------------------------------------------------

def claim_session(
    session_id: str,
    *,
    expected_agent_type_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Flip an allocated session to claimed (allocated → claimed, append-only).

    Validates: session exists, current status is 'allocated', and optionally
    enforces parent-lineage by comparing agent_type_id against
    ``expected_agent_type_id``. Returns the updated session item.

    Raises ValueError when the session is missing, already past 'allocated',
    or when the agent_type_id lineage check fails.
    """
    if not session_id:
        raise ValueError("session_id is required")

    ddb = _get_ddb()
    now = _now_z()
    condition = "#st = :allocated"
    expr_names: Dict[str, str] = {"#st": "status"}
    expr_values: Dict[str, Any] = {
        ":claimed": _serialize("claimed"),
        ":allocated": _serialize("allocated"),
        ":now": _serialize(now),
    }
    if expected_agent_type_id:
        condition = "#st = :allocated AND agent_type_id = :exp_agt"
        expr_values[":exp_agt"] = _serialize(expected_agent_type_id)

    try:
        resp = ddb.update_item(
            TableName=AGENT_SESSIONS_TABLE,
            Key={"session_id": _serialize(session_id)},
            UpdateExpression="SET #st = :claimed, claimed_at = :now",
            ConditionExpression=condition,
            ExpressionAttributeNames=expr_names,
            ExpressionAttributeValues=expr_values,
            ReturnValues="ALL_NEW",
        )
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            existing = get_session(session_id)
            if existing is None:
                raise ValueError(f"Session {session_id!r} not found") from exc
            if existing.get("status") != "allocated":
                raise ValueError(
                    f"Session {session_id!r} is not claimable: status={existing.get('status')!r}"
                ) from exc
            raise ValueError(
                f"Session {session_id!r} agent_type_id lineage mismatch "
                f"(expected {expected_agent_type_id!r})"
            ) from exc
        raise

    updated = _deserialize(resp.get("Attributes", {}))
    logger.info("[INFO] Claimed session %s", session_id)
    return updated


_MAX_RETIREMENT_TRANSACTION_ITEMS = 100


def _task_display_id(task: Mapping[str, Any]) -> str:
    item_id = str(task.get("item_id") or "").strip()
    if item_id:
        return item_id
    record_id = str(task.get("record_id") or "").strip()
    return record_id.split("#", 1)[-1] if "#" in record_id else record_id


def _tracker_project_ids() -> List[str]:
    """Project partition keys, read from the (tiny) projects table."""
    ddb = _get_ddb()
    ids: List[str] = []
    kwargs: Dict[str, Any] = {"TableName": PROJECTS_TABLE, "ProjectionExpression": "project_id"}
    while True:
        resp = ddb.scan(**kwargs)
        ids.extend(
            str(item.get("project_id", {}).get("S") or "").strip() for item in resp.get("Items", [])
        )
        last_key = resp.get("LastEvaluatedKey")
        if not last_key:
            break
        kwargs["ExclusiveStartKey"] = last_key
    return sorted({pid for pid in ids if pid})


def _checked_out_tasks_for_session(session_id: str) -> List[Dict[str, Any]]:
    """Return task records whose checkout is currently held by ``session_id``.

    ENC-TSK-T76 (ENC-PLN-110 E-B3): no tracker-table Scan. The tracker table's primary key is
    (project_id HASH, record_id RANGE = "task#<id>"), and no index is keyed by session, so the
    narrowest key-based read is one Query per project over the ``task#`` sort-key prefix, with the
    session predicate as a filter on those rows only.
    """
    if not session_id:
        return []
    ddb = _get_ddb()
    tasks: List[Dict[str, Any]] = []
    for project_id in _tracker_project_ids():
        query_kwargs: Dict[str, Any] = {
            "TableName": TRACKER_TABLE,
            "KeyConditionExpression": "project_id = :pid AND begins_with(#rid, :task_pfx)",
            "FilterExpression": (
                "active_agent_session_id = :sid "
                "AND (#active = :true OR checkout_state = :checked_out)"
            ),
            "ExpressionAttributeNames": {
                "#rid": "record_id",
                "#active": "active_agent_session",
            },
            "ExpressionAttributeValues": {
                ":pid": _serialize(project_id),
                ":sid": _serialize(session_id),
                ":task_pfx": _serialize("task#"),
                ":true": _serialize(True),
                ":checked_out": _serialize("checked_out"),
            },
        }
        while True:
            resp = ddb.query(**query_kwargs)
            tasks.extend(_deserialize(raw) for raw in resp.get("Items", []))
            last_key = resp.get("LastEvaluatedKey")
            if not last_key:
                break
            query_kwargs["ExclusiveStartKey"] = last_key
    return tasks


def _sci_revoke_transact_item(
    session: Mapping[str, Any], *, reason: str, now: str
) -> tuple[Optional[Dict[str, Any]], Optional[str]]:
    token_id = str(session.get("sci_token_id") or "").strip()
    if not token_id:
        return None, None

    ddb = _get_ddb()
    raw = ddb.get_item(
        TableName=CHECKOUT_TOKENS_TABLE,
        Key={"pk": _serialize(token_id)},
    ).get("Item")
    if not raw:
        return None, None
    token = _deserialize(raw)
    if bool(token.get("revoked")):
        return None, None

    return {
        "Update": {
            "TableName": CHECKOUT_TOKENS_TABLE,
            "Key": {"pk": _serialize(token_id)},
            "UpdateExpression": (
                "SET revoked = :t, revoked_at = :now, revocation_reason = :reason"
            ),
            "ConditionExpression": (
                "attribute_exists(pk) AND (attribute_not_exists(revoked) OR revoked = :f)"
            ),
            "ExpressionAttributeValues": {
                ":t": _serialize(True),
                ":f": _serialize(False),
                ":now": _serialize(now),
                ":reason": _serialize(reason),
            },
        }
    }, token_id


def _checkout_release_transact_items(
    session_id: str, tasks: List[Mapping[str, Any]], *, reason: str, now: str
) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    note = f"Checkout released because agent session {session_id} retired ({reason})"
    history_entry = {"M": {
        "timestamp": _serialize(now),
        "status": _serialize("worklog"),
        "description": _serialize(f"[RETIREMENT-RELEASE] {note}"),
    }}
    for task in tasks:
        project_id = str(task.get("project_id") or "").strip()
        record_id = str(task.get("record_id") or "").strip()
        if not project_id or not record_id:
            continue
        items.append({
            "Update": {
                "TableName": TRACKER_TABLE,
                "Key": {
                    "project_id": _serialize(project_id),
                    "record_id": _serialize(record_id),
                },
                "UpdateExpression": (
                    "SET active_agent_session = :f, "
                    "active_agent_session_id = :empty_s, "
                    "active_agent_session_parent = :f, "
                    "checkout_state = :checked_in, "
                    "checked_in_by = :sid, checked_in_at = :now, "
                    "updated_at = :now, last_update_note = :note, "
                    "sync_version = if_not_exists(sync_version, :zero) + :one, "
                    "history = list_append(if_not_exists(history, :empty_l), :hentry)"
                ),
                "ConditionExpression": (
                    "attribute_exists(#rid) AND active_agent_session_id = :sid"
                ),
                "ExpressionAttributeNames": {"#rid": "record_id"},
                "ExpressionAttributeValues": {
                    ":f": _serialize(False),
                    ":empty_s": _serialize(""),
                    ":checked_in": _serialize("checked_in"),
                    ":sid": _serialize(session_id),
                    ":now": _serialize(now),
                    ":note": _serialize(note),
                    ":zero": {"N": "0"},
                    ":one": {"N": "1"},
                    ":empty_l": {"L": []},
                    ":hentry": {"L": [history_entry]},
                },
            }
        })
    return items


class SessionHoldsTasks(Exception):
    """ENC-TSK-U28-0P: the session holds tasks and the caller may not release them."""

    def __init__(self, session_id: str, task_ids: List[str]) -> None:
        super().__init__(f"Session {session_id!r} holds {len(task_ids)} checked-out task(s)")
        self.task_ids = task_ids


def retire_session_with_checkout_release(
    session_id: str, *, reason: str = "explicit_retire", claim: Any = None, may_release: bool = True
) -> Dict[str, Any]:
    """Retire a live session and atomically release task checkouts it owns.

    ENC-TSK-U28-0P: without ``may_release`` a session that holds tasks is retired only when ``claim`` is its own
    Session Claim ID (SessionHoldsTasks otherwise, and nothing is written). The sweeps keep the default: they end a
    session because its time is over, not because somebody asked.

    The transaction includes the append-only session retirement, SCI revocation
    when an unrevoked SCI exists, and every task checkout release currently held
    by the session. A failure leaves all three surfaces untouched.
    """
    if not session_id:
        raise ValueError("session_id is required")

    session = get_session(session_id)
    if session is None:
        raise ValueError(f"Session {session_id!r} not found")
    status = str(session.get("status") or "").strip()
    if status == "retired":
        raise ValueError(f"Session {session_id!r} is already retired")
    if status not in {"allocated", "claimed"}:
        raise ValueError(f"Session {session_id!r} cannot be retired from status={status!r}")

    ddb = _get_ddb()
    now = _now_z()
    tasks = _checked_out_tasks_for_session(session_id)
    task_ids = [_task_display_id(task) for task in tasks]
    own_claim = str(session.get("sci_token_id") or "").strip()
    is_own = bool(own_claim) and hmac.compare_digest(own_claim.encode(), str(claim or "").strip().encode())
    if task_ids and not may_release and not is_own:
        raise SessionHoldsTasks(session_id, task_ids)

    transact_items: List[Dict[str, Any]] = [{
        "Update": {
            "TableName": AGENT_SESSIONS_TABLE,
            "Key": {"session_id": _serialize(session_id)},
            "UpdateExpression": "SET #st = :retired",
            "ConditionExpression": "#st = :allocated OR #st = :claimed",
            "ExpressionAttributeNames": {"#st": "status"},
            "ExpressionAttributeValues": {
                ":retired": _serialize("retired"),
                ":allocated": _serialize("allocated"),
                ":claimed": _serialize("claimed"),
            },
        }
    }]
    sci_item, sci_token_id = _sci_revoke_transact_item(session, reason=reason, now=now)
    if sci_item:
        transact_items.append(sci_item)
    transact_items.extend(_checkout_release_transact_items(session_id, tasks, reason=reason, now=now))
    if len(transact_items) > _MAX_RETIREMENT_TRANSACTION_ITEMS:
        raise ValueError(
            f"Session {session_id!r} has too many checkout releases for one atomic "
            f"transaction ({len(transact_items)} items)."
        )

    try:
        ddb.transact_write_items(TransactItems=transact_items)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") in {
            "ConditionalCheckFailedException",
            "TransactionCanceledException",
        }:
            existing = get_session(session_id)
            if existing is None:
                raise ValueError(f"Session {session_id!r} not found") from exc
            if existing.get("status") == "retired":
                raise ValueError(f"Session {session_id!r} is already retired") from exc
            raise ValueError(
                f"Session {session_id!r} cannot be retired from status={existing.get('status')!r}"
            ) from exc
        raise

    updated = get_session(session_id) or {**session, "status": "retired"}
    logger.info("[INFO] Retired session %s", session_id)
    if task_ids:
        logger.info(
            "[INFO] Released %d checkout(s) for retired session %s: %s",
            len(task_ids), session_id, task_ids,
        )
    if sci_token_id:
        logger.info(
            "[INFO] Revoked the SCI of session %s (reason=%s)", session_id, reason,
        )
    return {
        "session": updated,
        "released_task_count": len(task_ids),
        "released_tasks": task_ids,
        "released_task_records": [
            {
                "project_id": str(task.get("project_id") or ""),
                "record_id": str(task.get("record_id") or ""),
                "task_id": _task_display_id(task),
            }
            for task in tasks
        ],
        "sci_revoked": bool(sci_token_id),
    }


def retire_session(session_id: str) -> Dict[str, Any]:
    """Flip a session to retired from any live state and release its checkouts."""
    result = retire_session_with_checkout_release(session_id, reason="explicit_retire")
    updated = result["session"]
    return updated


def touch_session_activity(session_id: str) -> bool:
    """Refresh a live session's ``last_activity_at`` heartbeat (ENC-TSK-J71).

    DOC-5B888FCA43B8 §5.9 / ENC-ISS-441: a listening agent polling
    ``escalation.watch`` performs only reads and would otherwise be idle-retired
    mid-wait. Each watch poll calls this to advance the heartbeat the idle
    sweep measures against (see ``_idle_reference``). Best-effort by contract:
    a missing or already-retired session returns False rather than failing the
    poll — the watch response reports ``session_touched`` so the caller can
    notice its session died. The 10-minute unclaim TTL is unaffected (that
    path reads ``created_at`` on allocated sessions only).
    """
    if not session_id:
        return False

    ddb = _get_ddb()
    try:
        ddb.update_item(
            TableName=AGENT_SESSIONS_TABLE,
            Key={"session_id": _serialize(session_id)},
            UpdateExpression="SET last_activity_at = :now",
            ConditionExpression="attribute_exists(session_id) AND (#st = :allocated OR #st = :claimed)",
            ExpressionAttributeNames={"#st": "status"},
            ExpressionAttributeValues={
                ":now": _serialize(dt.datetime.now(dt.timezone.utc).strftime(_TS_FORMAT)),
                ":allocated": _serialize("allocated"),
                ":claimed": _serialize("claimed"),
            },
        )
        return True
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            return False
        raise


# ---------------------------------------------------------------------------
# Session Claim ID (SCI) tokens — ENC-ISS-441 / ENC-TSK-J92 (ENC-FTR-122)
# ---------------------------------------------------------------------------

SCI_PREFIX = "SCI"
# 24h session lifetime per the ENC-ISS-441 spec — deliberately distinct from the checkout
# service's 90-day CAI/CCI TTL. The checkout-tokens table's native TTL hard-deletes the
# record at expiry, which is CORRECT here (a token is not append-only session state):
# an absent token reads as invalid at the Ph3 enforcement gate, i.e. expiry fails closed.
SCI_TTL_SECONDS = 86400


# ---------------------------------------------------------------------------
# Public form of a session item (ENC-ISS-953 / ENC-TSK-T66-0Z)
# ---------------------------------------------------------------------------
# The session item stores the session's live Session Claim ID as ``sci_token_id``: the token IS
# the credential the session writes with. No answer and no log line may carry it, except the
# claim answer's own top-level ``sci`` field (the caller needs it once). Every handler that
# returns a session item goes through ``public_session``; internal readers (revoke, retire,
# the validation gates) keep reading the full item with ``get_session``.

_SCI_SHAPED_RE = re.compile(r"SCI-[0-9a-fA-F]{32}")
_SCI_REDACTED = "[sci removed]"


def redact_sci(text: Any) -> str:
    """Return ``text`` with every value shaped like an SCI replaced; for log lines and messages."""
    return _SCI_SHAPED_RE.sub(_SCI_REDACTED, str(text))


def _scrub_sci_value(value: Any) -> Any:
    """Copy ``value`` with SCI-shaped strings removed from dict values/list items and
    replaced inside longer strings; the input is never mutated."""
    if isinstance(value, str):
        return _SCI_SHAPED_RE.sub(_SCI_REDACTED, value)
    if isinstance(value, Mapping):
        out: Dict[Any, Any] = {}
        for key, inner in value.items():
            if isinstance(inner, str) and _SCI_SHAPED_RE.fullmatch(inner.strip()):
                continue  # a whole value shaped like an sci is dropped, not masked
            out[key] = _scrub_sci_value(inner)
        return out
    if isinstance(value, (list, tuple)):
        return [
            _scrub_sci_value(inner)
            for inner in value
            if not (isinstance(inner, str) and _SCI_SHAPED_RE.fullmatch(inner.strip()))
        ]
    return value


def public_session(item: Optional[Mapping[str, Any]]) -> Optional[Dict[str, Any]]:
    """The public form of a session item: ``sci_token_id`` and any SCI-shaped value removed,
    ``has_sci`` true or false in their place. Returns None for None."""
    if item is None:
        return None
    has_sci = bool(str(item.get("sci_token_id") or "").strip())
    out = _scrub_sci_value({k: v for k, v in item.items() if k != "sci_token_id"})
    out["has_sci"] = has_sci
    return out


def mint_sci(session: Mapping[str, Any]) -> Dict[str, Any]:
    """Mint a Session Claim ID for a just-claimed session (ENC-ISS-441 / ENC-TSK-J92).

    Server-only: issued exclusively by ``agent.claim`` on the allocated -> claimed flip.
    Writes the token to the checkout-tokens table (pk = SCI-{uuid4_hex}, token_type=SCI —
    the same key discipline as the checkout service's CAI/CCI records) and stamps
    ``sci_token_id`` on the session item as a post-mint attribute (the same pattern as
    ``last_activity_at``, so SESSION_NODE_PROPERTIES / the mint shape are unchanged).
    The session stamp makes revocation a direct lookup — never a table scan.
    """
    session_id = str(session.get("session_id") or "").strip()
    agent_type_id = str(session.get("agent_type_id") or "").strip()
    if not session_id:
        raise ValueError("session with session_id is required to mint an SCI")

    ddb = _get_ddb()
    now_dt = dt.datetime.now(dt.timezone.utc)
    token_id = f"{SCI_PREFIX}-{uuid.uuid4().hex}"
    issued_at = now_dt.strftime(_TS_FORMAT)
    expires_epoch = int(now_dt.timestamp()) + SCI_TTL_SECONDS

    ddb.put_item(
        TableName=CHECKOUT_TOKENS_TABLE,
        Item={
            "pk": _serialize(token_id),
            "token_type": _serialize("SCI"),
            "session_id": _serialize(session_id),
            "agent_type_id": _serialize(agent_type_id),
            "issued_at": _serialize(issued_at),
            "revoked": _serialize(False),
            "ttl": {"N": str(expires_epoch)},
        },
        ConditionExpression="attribute_not_exists(pk)",
    )
    ddb.update_item(
        TableName=AGENT_SESSIONS_TABLE,
        Key={"session_id": _serialize(session_id)},
        UpdateExpression="SET sci_token_id = :tok",
        ConditionExpression="attribute_exists(session_id) AND #st = :claimed",
        ExpressionAttributeNames={"#st": "status"},
        ExpressionAttributeValues={
            ":tok": _serialize(token_id),
            ":claimed": _serialize("claimed"),
        },
    )
    logger.info("[INFO] Minted SCI for session %s", session_id)
    return {
        "token_id": token_id,
        "token_type": "SCI",
        "session_id": session_id,
        "agent_type_id": agent_type_id,
        "issued_at": issued_at,
        "ttl": expires_epoch,
        "revoked": False,
    }


def revoke_sci_for_session(
    session_id: str, *, reason: str = "explicit_retire"
) -> Optional[Dict[str, Any]]:
    """Revoke the SCI bound to a session, if any (ENC-ISS-441 / ENC-TSK-J92).

    Idempotent by construction: a session with no ``sci_token_id`` returns None; a token
    that is already revoked (or TTL-expired out of the table) is reported with
    ``already_revoked`` and the first revocation's metadata is never overwritten.
    Callers: ``agent.retire`` (reason=explicit_retire) and the ENC-TSK-J94 sweeps
    (reason=unclaim_ttl_exceeded / idle_ttl_exceeded).
    """
    if not session_id:
        raise ValueError("session_id is required")
    session = get_session(session_id)
    if session is None:
        raise ValueError(f"Session {session_id!r} not found")
    token_id = str(session.get("sci_token_id") or "").strip()
    if not token_id:
        return None

    ddb = _get_ddb()
    try:
        resp = ddb.update_item(
            TableName=CHECKOUT_TOKENS_TABLE,
            Key={"pk": _serialize(token_id)},
            UpdateExpression=(
                "SET revoked = :t, revoked_at = :now, revocation_reason = :reason"
            ),
            ConditionExpression="attribute_exists(pk) AND revoked = :f",
            ExpressionAttributeValues={
                ":t": _serialize(True),
                ":f": _serialize(False),
                ":now": _serialize(_now_z()),
                ":reason": _serialize(reason),
            },
            ReturnValues="ALL_NEW",
        )
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            logger.info(
                "[INFO] The SCI of session %s is already revoked or expired", session_id
            )
            return {
                "token_id": token_id,
                "session_id": session_id,
                "revoked": True,
                "already_revoked": True,
            }
        raise

    revoked = _deserialize(resp.get("Attributes", {}))
    logger.info(
        "[INFO] Revoked the SCI of session %s (reason=%s)", session_id, reason
    )
    return revoked


# ---------------------------------------------------------------------------
# Idle-sweep backstop — ENC-TSK-I71 (ENC-FTR-117 AC#8)
# ---------------------------------------------------------------------------

def _idle_reference(item: Mapping[str, Any]) -> str:
    """Return the timestamp marking a session's most recent activity.

    ENC-TSK-J71 (DOC-5B888FCA43B8 §5.9): ``last_activity_at`` — the heartbeat
    advanced by every ``escalation.watch`` poll — takes precedence when present,
    so a listening agent waiting on io's approval is not idle-retired. Sessions
    that never polled fall back to the last lifecycle transition: ``claimed_at``
    for claimed sessions, else ``created_at``.
    """
    return str(
        item.get("last_activity_at")
        or item.get("claimed_at")
        or item.get("created_at")
        or ""
    )


def sweep_idle_sessions(
    *,
    idle_threshold_seconds: int = AGENT_SESSIONS_IDLE_THRESHOLD_SECONDS,
    now: Optional[dt.datetime] = None,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Reap abandoned sessions: flip live sessions (allocated/claimed) idle past the
    threshold to ``retired``.

    This is the TTL idle-sweep backstop of ENC-FTR-117 AC#8 — the third leg after
    append-only storage (ENC-TSK-I37) and explicit ``agent.retire`` (ENC-TSK-I38). It is a
    backstop for sessions whose agent died or hung without calling ``agent.retire``.

    Idleness is measured from the session's last lifecycle transition (``_idle_reference``):
    a session is a candidate when that timestamp is strictly older than
    ``now - idle_threshold_seconds``.

    Append-only and idempotent by construction:

      * Each candidate is retired through ``retire_session`` — the SAME conditional
        ``UpdateItem`` (``#st = :allocated OR #st = :claimed`` -> ``retired``) used by
        ``agent.retire``. Nothing is ever deleted; this is deliberately NOT DynamoDB native
        TTL (native TTL hard-deletes and would violate the append-only retire model).
      * Already-retired sessions never enter the candidate set (the scan filters to live
        statuses), so re-running produces no duplicate state changes.
      * A candidate concurrently retired between scan and update fails the conditional check
        and is recorded under ``skipped`` rather than erroring the whole sweep.

    Args:
        idle_threshold_seconds: age past which a live session is considered abandoned.
        now: reference instant (defaults to current UTC); injectable for testing.
        dry_run: when True, report candidates without mutating any session.

    Returns a summary dict (counts + ids).
    """
    if isinstance(idle_threshold_seconds, bool) or not isinstance(idle_threshold_seconds, int):
        raise ValueError(
            f"idle_threshold_seconds must be an int, got {type(idle_threshold_seconds).__name__}"
        )
    if idle_threshold_seconds < 0:
        raise ValueError(f"idle_threshold_seconds must be >= 0, got {idle_threshold_seconds}")

    now_dt = now or dt.datetime.now(dt.timezone.utc)
    cutoff = (now_dt - dt.timedelta(seconds=idle_threshold_seconds)).strftime(_TS_FORMAT)

    ddb = _get_ddb()
    scan_kwargs: Dict[str, Any] = {
        "TableName": AGENT_SESSIONS_TABLE,
        "FilterExpression": (
            "NOT begins_with(session_id, :ctr_pfx) "
            "AND (#st = :allocated OR #st = :claimed)"
        ),
        "ExpressionAttributeNames": {"#st": "status"},
        "ExpressionAttributeValues": {
            ":ctr_pfx": _serialize("counter#"),
            ":allocated": _serialize("allocated"),
            ":claimed": _serialize("claimed"),
        },
    }

    scanned_live = 0
    candidate_ids: List[str] = []
    scan = ddb.scan(**scan_kwargs)
    while True:
        for raw in scan.get("Items", []):
            item = _deserialize(raw)
            scanned_live += 1
            ref = _idle_reference(item)
            if ref and ref < cutoff:
                candidate_ids.append(item["session_id"])
        last_key = scan.get("LastEvaluatedKey")
        if not last_key:
            break
        scan = ddb.scan(ExclusiveStartKey=last_key, **scan_kwargs)

    retired: List[str] = []
    skipped: List[Dict[str, str]] = []
    revoked_sci_count = 0
    released_tasks: List[str] = []
    released_by_session: Dict[str, List[str]] = {}
    if not dry_run:
        for sid in candidate_ids:
            try:
                result = retire_session_with_checkout_release(
                    sid, reason="idle_ttl_exceeded"
                )
                retired.append(sid)
            except ValueError as exc:
                # Concurrently retired/transitioned between scan and update — idempotent skip.
                skipped.append({"session_id": sid, "reason": str(exc)})
                continue
            except Exception as exc:  # noqa: BLE001
                # ENC-TSK-T76: the checkout lookup reads the projects table and the tracker by key.
                # A read failure (throttle, permission, missing table) must not abort the sweep or
                # retire a session whose checkouts could not be found: the session stays live, is
                # reported as skipped, and the next sweep retries it.
                logger.error("[ERROR] idle sweep: retirement of one session failed: %s", type(exc).__name__)
                skipped.append({"session_id": sid, "reason": f"retire_failed:{type(exc).__name__}"})
                continue
            if result.get("sci_revoked"):
                revoked_sci_count += 1
            task_ids = [str(t) for t in result.get("released_tasks", [])]
            if task_ids:
                released_tasks.extend(task_ids)
                released_by_session[sid] = task_ids

    summary: Dict[str, Any] = {
        "enabled": True,
        "dry_run": dry_run,
        "idle_threshold_seconds": idle_threshold_seconds,
        "cutoff": cutoff,
        "scanned_live": scanned_live,
        "candidate_count": len(candidate_ids),
        "candidate_ids": candidate_ids,
        "retired_count": len(retired),
        "retired": retired,
        "skipped_count": len(skipped),
        "skipped": skipped,
        "revoked_sci_count": revoked_sci_count,
        "released_task_count": len(released_tasks),
        "released_tasks": released_tasks,
        "released_by_session": released_by_session,
    }
    logger.info("[INFO] Agent-session idle-sweep: %s", json.dumps(summary, default=str))
    return summary


def _revoke_sci_after_sweep(session_id: str, *, reason: str) -> Optional[str]:
    """Best-effort SCI revocation for a just-swept session (ENC-ISS-441 / ENC-TSK-J94).

    Returns the token id when THIS call performed the revocation; None when the session
    had no SCI, the token was already revoked (idempotent re-run), or revocation failed
    (logged — the next sweep pass re-revokes, and an expired token fails closed anyway).
    """
    try:
        revoked = revoke_sci_for_session(session_id, reason=reason)
    except (ValueError, BotoCoreError, ClientError) as exc:
        logger.warning(
            "[ERROR] SCI revocation failed for swept session %s (reason=%s): %s",
            session_id, reason, redact_sci(exc),
        )
        return None
    if revoked and not revoked.get("already_revoked"):
        token_id = str(revoked.get("token_id") or revoked.get("pk") or "")
        logger.info(
            "[INFO] Revoked the SCI of swept session %s (reason=%s)", session_id, reason,
        )
        return token_id or None
    return None


def sweep_unclaimed_sessions(
    *,
    unclaim_ttl_minutes: int = AGENT_SESSIONS_UNCLAIM_TTL_MINUTES,
    now: Optional[dt.datetime] = None,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Reap ghost registrations: ``allocated`` sessions never claimed within the TTL
    (ENC-ISS-441 retirement lifecycle part 1 / ENC-TSK-J94).

    A session that calls ``agent.register`` but never ``agent.claim`` within
    ``unclaim_ttl_minutes`` (default 10) of ``created_at`` is flipped to ``retired`` —
    the ENC-ISS-441 evidence found 10 of 24 production sessions in exactly this ghost
    state. The reference timestamp is strictly ``created_at`` (an allocated session has
    no claim heartbeat by definition; io design decision on the issue).

    Same append-only, idempotent construction as ``sweep_idle_sessions``: candidates are
    retired through ``retire_session``'s conditional flip, concurrent transitions are
    skipped, nothing is deleted. Although an allocated session should have no SCI (SCIs
    are minted at claim), revocation is still attempted per retired session as
    defense-in-depth (reason=unclaim_ttl_exceeded).
    """
    if isinstance(unclaim_ttl_minutes, bool) or not isinstance(unclaim_ttl_minutes, int):
        raise ValueError(
            f"unclaim_ttl_minutes must be an int, got {type(unclaim_ttl_minutes).__name__}"
        )
    if unclaim_ttl_minutes < 0:
        raise ValueError(f"unclaim_ttl_minutes must be >= 0, got {unclaim_ttl_minutes}")

    now_dt = now or dt.datetime.now(dt.timezone.utc)
    cutoff = (now_dt - dt.timedelta(minutes=unclaim_ttl_minutes)).strftime(_TS_FORMAT)

    ddb = _get_ddb()
    scan_kwargs: Dict[str, Any] = {
        "TableName": AGENT_SESSIONS_TABLE,
        "FilterExpression": (
            "NOT begins_with(session_id, :ctr_pfx) AND #st = :allocated"
        ),
        "ExpressionAttributeNames": {"#st": "status"},
        "ExpressionAttributeValues": {
            ":ctr_pfx": _serialize("counter#"),
            ":allocated": _serialize("allocated"),
        },
    }

    scanned_allocated = 0
    candidate_ids: List[str] = []
    scan = ddb.scan(**scan_kwargs)
    while True:
        for raw in scan.get("Items", []):
            item = _deserialize(raw)
            scanned_allocated += 1
            created_at = str(item.get("created_at") or "")
            if created_at and created_at < cutoff:
                candidate_ids.append(item["session_id"])
        last_key = scan.get("LastEvaluatedKey")
        if not last_key:
            break
        scan = ddb.scan(ExclusiveStartKey=last_key, **scan_kwargs)

    retired: List[str] = []
    skipped: List[Dict[str, str]] = []
    revoked_sci_count = 0
    released_tasks: List[str] = []
    released_by_session: Dict[str, List[str]] = {}
    if not dry_run:
        for sid in candidate_ids:
            try:
                result = retire_session_with_checkout_release(
                    sid, reason="unclaim_ttl_exceeded"
                )
                retired.append(sid)
            except ValueError as exc:
                # Claimed or retired between scan and update — idempotent skip.
                skipped.append({"session_id": sid, "reason": str(exc)})
                continue
            if result.get("sci_revoked"):
                revoked_sci_count += 1
            task_ids = [str(t) for t in result.get("released_tasks", [])]
            if task_ids:
                released_tasks.extend(task_ids)
                released_by_session[sid] = task_ids

    summary: Dict[str, Any] = {
        "enabled": True,
        "dry_run": dry_run,
        "unclaim_ttl_minutes": unclaim_ttl_minutes,
        "cutoff": cutoff,
        "scanned_allocated": scanned_allocated,
        "candidate_count": len(candidate_ids),
        "candidate_ids": candidate_ids,
        "retired_count": len(retired),
        "retired": retired,
        "skipped_count": len(skipped),
        "skipped": skipped,
        "revoked_sci_count": revoked_sci_count,
        "released_task_count": len(released_tasks),
        "released_tasks": released_tasks,
        "released_by_session": released_by_session,
    }
    logger.info("[INFO] Agent-session unclaim-sweep: %s", json.dumps(summary, default=str))
    return summary


def _checked_out_session_task_candidates() -> List[Dict[str, Any]]:
    ddb = _get_ddb()
    scan_kwargs: Dict[str, Any] = {
        "TableName": TRACKER_TABLE,
        "FilterExpression": (
            "begins_with(#rid, :task_pfx) AND active_agent_session_id <> :empty_s "
            "AND (#active = :true OR checkout_state = :checked_out)"
        ),
        "ExpressionAttributeNames": {
            "#rid": "record_id",
            "#active": "active_agent_session",
        },
        "ExpressionAttributeValues": {
            ":task_pfx": _serialize("task#"),
            ":empty_s": _serialize(""),
            ":true": _serialize(True),
            ":checked_out": _serialize("checked_out"),
        },
    }
    tasks: List[Dict[str, Any]] = []
    scan = ddb.scan(**scan_kwargs)
    while True:
        tasks.extend(_deserialize(raw) for raw in scan.get("Items", []))
        last_key = scan.get("LastEvaluatedKey")
        if not last_key:
            break
        scan = ddb.scan(ExclusiveStartKey=last_key, **scan_kwargs)
    return tasks


def _release_retired_session_checkouts(
    session_id: str, tasks: List[Mapping[str, Any]], *, reason: str
) -> Dict[str, Any]:
    session = get_session(session_id)
    if session is None:
        return {
            "session_id": session_id,
            "released_task_count": 0,
            "released_tasks": [],
            "skipped": True,
            "reason": "session_not_found",
        }
    if session.get("status") != "retired":
        return {
            "session_id": session_id,
            "released_task_count": 0,
            "released_tasks": [],
            "skipped": True,
            "reason": f"session_status_{session.get('status')}",
        }

    now = _now_z()
    transact_items: List[Dict[str, Any]] = []
    sci_item, sci_token_id = _sci_revoke_transact_item(session, reason=reason, now=now)
    if sci_item:
        transact_items.append(sci_item)
    transact_items.extend(_checkout_release_transact_items(session_id, tasks, reason=reason, now=now))
    if not transact_items:
        return {
            "session_id": session_id,
            "released_task_count": 0,
            "released_tasks": [],
            "sci_revoked": False,
        }
    if len(transact_items) > _MAX_RETIREMENT_TRANSACTION_ITEMS:
        raise ValueError(
            f"Retired session {session_id!r} has too many checkout releases for one "
            f"atomic transaction ({len(transact_items)} items)."
        )

    _get_ddb().transact_write_items(TransactItems=transact_items)
    task_ids = [_task_display_id(task) for task in tasks]
    return {
        "session_id": session_id,
        "released_task_count": len(task_ids),
        "released_tasks": task_ids,
        "released_task_records": [
            {
                "project_id": str(task.get("project_id") or ""),
                "record_id": str(task.get("record_id") or ""),
                "task_id": _task_display_id(task),
            }
            for task in tasks
        ],
        "sci_revoked": bool(sci_token_id),
    }


def release_checkouts_for_retired_sessions(
    *, dry_run: bool = False, session_ids: Optional[List[str]] = None
) -> Dict[str, Any]:
    """One-time backfill: release task checkouts held by already-retired sessions."""
    requested = {str(sid).strip() for sid in (session_ids or []) if str(sid).strip()}
    checked_out = _checked_out_session_task_candidates()
    by_session: Dict[str, List[Dict[str, Any]]] = {}
    skipped_live: List[Dict[str, str]] = []
    for task in checked_out:
        sid = str(task.get("active_agent_session_id") or "").strip()
        if not sid or (requested and sid not in requested):
            continue
        session = get_session(sid)
        if session and session.get("status") == "retired":
            by_session.setdefault(sid, []).append(task)
        else:
            skipped_live.append({
                "session_id": sid,
                "task_id": _task_display_id(task),
                "reason": "session_not_retired" if session else "session_not_found",
            })

    released_tasks: List[str] = []
    released_by_session: Dict[str, List[str]] = {}
    session_results: List[Dict[str, Any]] = []
    if not dry_run:
        for sid, tasks in sorted(by_session.items()):
            result = _release_retired_session_checkouts(
                sid, tasks, reason="retired_session_backfill"
            )
            session_results.append(result)
            task_ids = [str(t) for t in result.get("released_tasks", [])]
            if task_ids:
                released_tasks.extend(task_ids)
                released_by_session[sid] = task_ids

    candidates_by_session = {
        sid: [_task_display_id(task) for task in tasks]
        for sid, tasks in sorted(by_session.items())
    }
    summary = {
        "success": True,
        "dry_run": dry_run,
        "candidate_session_count": len(by_session),
        "candidate_task_count": sum(len(tasks) for tasks in by_session.values()),
        "candidates_by_session": candidates_by_session,
        "released_session_count": len(released_by_session),
        "released_task_count": len(released_tasks),
        "released_tasks": released_tasks,
        "released_by_session": released_by_session,
        "session_results": session_results,
        "skipped_live_count": len(skipped_live),
        "skipped_live": skipped_live,
    }
    logger.info(
        "[INFO] Retired-session checkout backfill: %s",
        json.dumps(summary, default=str),
    )
    return summary


# ---------------------------------------------------------------------------
# Directory reads — paginated scans (ENC-TSK-I38)
# ---------------------------------------------------------------------------

def list_sessions(
    *,
    status: Optional[str] = None,
    agent_type_id: Optional[str] = None,
    credential_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Return all session nodes, excluding counter# sentinel rows.

    Accepts optional ``status``, ``agent_type_id`` and ``credential_id`` filters. The
    ``credential_id`` filter (ENC-TSK-J04) powers the revoke cascade's session reap.
    Results are returned in DynamoDB scan order (unordered within a page).
    """
    ddb = _get_ddb()
    filter_parts = ["NOT begins_with(session_id, :ctr_pfx)"]
    expr_names: Dict[str, str] = {}
    expr_values: Dict[str, Any] = {":ctr_pfx": _serialize("counter#")}

    if status:
        filter_parts.append("#st = :status")
        expr_names["#st"] = "status"
        expr_values[":status"] = _serialize(status)
    if agent_type_id:
        filter_parts.append("agent_type_id = :agt")
        expr_values[":agt"] = _serialize(agent_type_id)
    if credential_id:
        filter_parts.append("credential_id = :cred")
        expr_values[":cred"] = _serialize(credential_id)

    kwargs: Dict[str, Any] = {
        "TableName": AGENT_SESSIONS_TABLE,
        "FilterExpression": " AND ".join(filter_parts),
        "ExpressionAttributeValues": expr_values,
    }
    if expr_names:
        kwargs["ExpressionAttributeNames"] = expr_names

    items: List[Dict[str, Any]] = []
    scan = ddb.scan(**kwargs)
    items.extend([_deserialize(r) for r in scan.get("Items", [])])
    while scan.get("LastEvaluatedKey"):
        scan = ddb.scan(**kwargs, ExclusiveStartKey=scan["LastEvaluatedKey"])
        items.extend([_deserialize(r) for r in scan.get("Items", [])])
    return items


def list_agent_types(*, status: Optional[str] = None) -> List[Dict[str, Any]]:
    """Return all agent-type nodes, excluding counter# sentinel rows.

    Accepts an optional ``status`` filter (``"active"`` or ``"deprecated"``).
    """
    ddb = _get_ddb()
    filter_parts = ["NOT begins_with(agent_type_id, :ctr_pfx)"]
    expr_names: Dict[str, str] = {}
    expr_values: Dict[str, Any] = {":ctr_pfx": _serialize("counter#")}

    if status:
        filter_parts.append("#st = :status")
        expr_names["#st"] = "status"
        expr_values[":status"] = _serialize(status)

    kwargs: Dict[str, Any] = {
        "TableName": AGENT_TYPES_TABLE,
        "FilterExpression": " AND ".join(filter_parts),
        "ExpressionAttributeValues": expr_values,
    }
    if expr_names:
        kwargs["ExpressionAttributeNames"] = expr_names

    items: List[Dict[str, Any]] = []
    scan = ddb.scan(**kwargs)
    items.extend([_deserialize(r) for r in scan.get("Items", [])])
    while scan.get("LastEvaluatedKey"):
        scan = ddb.scan(**kwargs, ExclusiveStartKey=scan["LastEvaluatedKey"])
        items.extend([_deserialize(r) for r in scan.get("Items", [])])
    return items


def find_agent_type(*, surface: str, model: str) -> Optional[Dict[str, Any]]:
    """Find the agent-type node whose canonical surface + model match the input.

    ENC-TSK-R80-0F: scans ALL pages of AGENT_TYPES_TABLE (the previous filtered scan read
    only the first page, so a match on a later page minted a duplicate) and compares the
    canonical normal form of both the request and each stored row, so a spelling variant
    ("Claude Code CLI") resolves to the existing row. Stored rows are never rewritten.

    Selection among matches is deterministic: active before deprecated, then a row already
    stored in canonical spelling, then the lowest ENC-AGT sequence. Returns None when no
    match exists. Used by agent.type.register for idempotency.
    """
    want = canonicalize_agent_type_fields(surface, model)
    ddb = _get_ddb()
    kwargs: Dict[str, Any] = {
        "TableName": AGENT_TYPES_TABLE,
        "FilterExpression": "NOT begins_with(agent_type_id, :ctr_pfx)",
        "ExpressionAttributeValues": {":ctr_pfx": _serialize("counter#")},
    }
    matches: List[Dict[str, Any]] = []
    while True:
        page = ddb.scan(**kwargs)
        for raw in page.get("Items", []):
            item = _deserialize(raw)
            have = canonicalize_agent_type_fields(item.get("surface"), item.get("model"))
            if have["surface"] == want["surface"] and have["model"] == want["model"]:
                matches.append(item)
        lek = page.get("LastEvaluatedKey")
        if not lek:
            break
        kwargs["ExclusiveStartKey"] = lek
    if not matches:
        return None

    def _rank(i: Dict[str, Any]):
        aid = str(i.get("agent_type_id") or "")
        exact = i.get("surface") == want["surface"] and i.get("model") == want["model"]
        return (i.get("status") != "active", not exact, len(aid), aid)

    return sorted(matches, key=_rank)[0]


# ---------------------------------------------------------------------------
# Agent-type / runtime canonical normal form (ENC-TSK-R80-0F / ENC-FTR-146 AC-1..AC-3)
# ---------------------------------------------------------------------------
#
# ONE documented normal form for the free-text surface / model / runtime strings so a
# spelling variant ("Claude Code CLI", "claude-code-cli", " CLAUDE_CODE_CLI ") resolves to the
# SAME agent type instead of minting a new ENC-AGT row. Read-side consumers (the devops
# governance mart, DVP-TSK-788) apply this same function/doc to canonicalize history.
#
# Rules (see governance dictionary entity coordination.agent_type_normal_form):
#   key(x)      = lowercase(strip(x)) with every run of non-[a-z0-9] collapsed to "_" and
#                 leading/trailing "_" trimmed.
#   surface     = _SURFACE_CANONICAL[key] when known (alias or live spelling), else key.
#                 Known canonical spellings are the ones already stored on live ENC-AGT rows
#                 (e.g. "claude.ai-webui", "cowork-desktop"), so no existing row changes.
#   model       = lowercase(strip(x)), whitespace/underscore runs -> "-", "-" runs collapsed;
#                 for "claude-*" models, dots in the version become "-" (claude-opus-5.5 ==
#                 claude-opus-5-5). Other dots are kept (gpt-5.5-thinking).
#   runtime     = _RUNTIME_CANONICAL[key] when an alias, else key.
# Empty / None input yields "".
_NON_ALNUM_RUN = re.compile(r"[^a-z0-9]+")
_SEP_RUN = re.compile(r"[\s_]+")
_DASH_RUN = re.compile(r"-{2,}")

# key -> canonical spelling. Canonical values for pre-existing surfaces keep the spelling
# already stored on live rows (backward compatible: existing ENC-AGT ids are untouched).
_SURFACE_CANONICAL: Dict[str, str] = {
    "claude_code_cli": "claude_code_cli",
    "claude_code": "claude_code_cli",
    "claude_code_terminal": "claude_code_cli",
    "cli": "claude_code_cli",
    "claude_code_desktop": "claude_code_desktop",
    "claude_ai_webui": "claude.ai-webui",
    "cowork_desktop": "cowork-desktop",
    "codex_terminal": "codex-terminal",
    "cursor_cloud_agent": "cursor-cloud-agent",
    "devin_webui": "devin-webui",
    "chatgpt_native_app": "chatgpt-native-app",
    "eventbridge_scheduler": "eventbridge-scheduler",
    "enceladus_recipe_runner": "enceladus-recipe-runner",
    # ENC-TSK-R82-0A: Lambda responder surface (matches the live prod ENC-AGT-00R row).
    "sns_anomaly_responder": "sns-anomaly-responder",
}

_RUNTIME_CANONICAL: Dict[str, str] = {
    "claude_code_cli": "claude_code_cli",
    "claude_code": "claude_code_cli",
    "cli": "claude_code_cli",
}


def _normal_key(value: Any) -> str:
    return _NON_ALNUM_RUN.sub("_", str(value or "").strip().lower()).strip("_")


def canonicalize_surface(value: Any) -> str:
    """Canonical agent-type surface (see normal-form rules above). '' for empty input."""
    key = _normal_key(value)
    return _SURFACE_CANONICAL.get(key, key)


def canonicalize_model(value: Any) -> str:
    """Canonical agent-type model (see normal-form rules above). '' for empty input."""
    out = _DASH_RUN.sub("-", _SEP_RUN.sub("-", str(value or "").strip().lower())).strip("-")
    if out.startswith("claude-"):
        out = out.replace(".", "-")
    return out


def canonicalize_runtime(value: Any) -> str:
    """Canonical session runtime (see normal-form rules above). '' for empty input."""
    key = _normal_key(value)
    return _RUNTIME_CANONICAL.get(key, key)


def canonicalize_agent_type_fields(
    surface: Any, model: Any, runtime: Any = None
) -> Dict[str, str]:
    """Single entry point for the agent surface/model/runtime normal form.

    Returns ``{"surface", "model", "runtime"}`` of canonical strings (runtime is ''
    when not supplied). Pure and idempotent: ``f(f(x)) == f(x)``. Downstream gates
    (ENC-FTR-146 W1.1 fail-closed register/claim, W1.8 usage_count) import this.
    """
    return {
        "surface": canonicalize_surface(surface),
        "model": canonicalize_model(model),
        "runtime": canonicalize_runtime(runtime),
    }


# ---------------------------------------------------------------------------
# Fail-closed identity gate (ENC-TSK-R81-0A / ENC-FTR-146 AC-4 / AC-5)
# ---------------------------------------------------------------------------
#
# agent.register / agent.claim accept an agent_type_id ONLY when it names an ACTIVE row in
# the agent-type directory. Free text ("claude-code", "coord-lead") is rejected, never
# mapped. surface (agent.type.register) and runtime (agent.register) are closed enums over
# the W0.6 normal form. The runtime enum was derived from the live agent-sessions table
# (2026-11-02 scan, 898 rows) so every runtime family in current use still registers; a
# caller that appends a free-text descriptor ("claude.ai-webui coordination-lead ...") or
# passes a mapping carrying a "surface" key resolves to its canonical family.
AGENT_TYPE_ID_PATTERN = re.compile(r"^ENC-AGT-[0-9A-Z]{3,}$")

ALLOWED_SURFACES = frozenset(set(_SURFACE_CANONICAL.values()) | {"test"})

ALLOWED_RUNTIMES = frozenset({
    "claude_code_cli", "claude_code_cli_subagent", "claude_code_desktop",
    "claude_code_desktop_subagent", "claude_code_remote", "claude_ai_webui",
    "cowork_desktop", "cursor", "cursor_desktop", "cursor_cloud_agent", "cursor_webui",
    "cursor_ide", "cursor_terminal", "cursor_composer", "codex_terminal", "codex_desktop",
    "devin_webui", "chatgpt_native_app", "recipe_runner", "enceladus_recipe_runner",
    "eventbridge_scheduler", "claude_agent_sdk", "claude_routine", "test",
    # ENC-TSK-R82-0A: AWS Lambda-hosted agents (sns-anomaly-responder registers per invocation).
    "aws_lambda",
})

# Exact-key aliases (never prefix-matched) -> canonical runtime.
_RUNTIME_ALIASES: Dict[str, str] = {
    "claude_code": "claude_code_cli",
    "cli": "claude_code_cli",
    "claude_code_terminal": "claude_code_cli",
    "claude_ai": "claude_ai_webui",
    "claude_ai_web": "claude_ai_webui",
    "webui": "claude_ai_webui",
    "claude_cowork_desktop": "cowork_desktop",
    "cursor_cloud": "cursor_cloud_agent",
    "codex": "codex_terminal",
    "chatgpt": "chatgpt_native_app",
    "devin": "devin_webui",
}
# Longest canonical runtime first so claude_code_cli_subagent_x wins over claude_code_cli.
_RUNTIME_PREFIX_ORDER = tuple(sorted(ALLOWED_RUNTIMES, key=len, reverse=True))
_EMBEDDED_SURFACE = re.compile(r"""['"]?surface['"]?\s*[:=]\s*['"]([^'"]+)['"]""", re.IGNORECASE)


class AgentFieldRejected(ValueError):
    """A register/claim/type-register field failed the fail-closed identity gate."""

    def __init__(self, field: str, value: Any, reason: str, message: str,
                 allowed: Optional[List[str]] = None) -> None:
        super().__init__(message)
        self.field = field
        self.value = value
        self.reason = reason
        self.allowed = allowed or []


def _runtime_from_key(key: str) -> str:
    if key in ALLOWED_RUNTIMES:
        return key
    if key in _RUNTIME_ALIASES:
        return _RUNTIME_ALIASES[key]
    for canon in _RUNTIME_PREFIX_ORDER:
        if key.startswith(canon + "_"):
            return canon
    return ""


def resolve_runtime(value: Any) -> str:
    """Return the canonical runtime for ``value`` or raise AgentFieldRejected (closed enum)."""
    if isinstance(value, Mapping):
        value = value.get("surface") or value.get("runtime") or ""
    raw = str(value or "")
    resolved = _runtime_from_key(_normal_key(raw))
    if not resolved:
        embedded = _EMBEDDED_SURFACE.search(raw)
        if embedded:
            resolved = _runtime_from_key(_normal_key(embedded.group(1)))
    if not resolved:
        allowed = sorted(ALLOWED_RUNTIMES)
        raise AgentFieldRejected(
            "runtime", raw, "not_in_enum",
            f"runtime {raw!r} is not an allowed runtime; allowed: {allowed}", allowed,
        )
    return resolved


def validate_surface(value: Any) -> str:
    """Return the canonical surface for ``value`` or raise AgentFieldRejected (closed enum)."""
    surface = canonicalize_surface(value)
    if surface not in ALLOWED_SURFACES:
        allowed = sorted(ALLOWED_SURFACES)
        raise AgentFieldRejected(
            "surface", str(value or ""), "not_in_enum",
            f"surface {value!r} is not an allowed surface; allowed: {allowed}", allowed,
        )
    return surface


def require_active_agent_type(agent_type_id: Any) -> Dict[str, Any]:
    """FK gate: return the ACTIVE agent-type row for ``agent_type_id`` or raise.

    Free text is rejected before any lookup (never mapped to a row); an unknown or
    deprecated id is rejected after a consistent read of the directory.
    """
    aid = str(agent_type_id or "").strip()
    if not AGENT_TYPE_ID_PATTERN.match(aid):
        raise AgentFieldRejected(
            "agent_type_id", aid, "not_an_agent_type_id",
            f"agent_type_id {aid!r} is not an ENC-AGT id; free-text agent types are "
            "rejected, not mapped. Pick an active id from agent.type.list.",
        )
    row = get_agent_type(aid)
    if row is None:
        raise AgentFieldRejected(
            "agent_type_id", aid, "unknown",
            f"agent_type_id {aid!r} does not exist; pick an active id from agent.type.list.",
        )
    if row.get("status") != "active":
        raise AgentFieldRejected(
            "agent_type_id", aid, "inactive",
            f"agent_type_id {aid!r} is not active (status={row.get('status')!r}); "
            "pick an active id from agent.type.list.",
        )
    return row


# ---------------------------------------------------------------------------
# Agent-credential lifecycle — CRED-<uuid4hex> (ENC-TSK-J04 / ENC-FTR-074 Ph3)
# ---------------------------------------------------------------------------
#
# A credential is the durable, revocable link between an agent IDENTITY (ENC-AGT-NNN)
# and the M2M auth material minted for it (ENC-FTR-074 Ph1/Ph2 dual-client Cognito).
# It rides the SAME async DynamoDB Streams -> EventBridge Pipe -> SQS -> graph_sync path
# as sessions/types; graph_sync projects :AgentCredential nodes and OWNED_BY / DERIVED_FROM
# edges. There is NO synchronous Neo4j write here — the graph is a derived read-index.
#
# Lifecycle:  issue -> (rotate)* -> revoke
#   * issue_credential:  active credential OWNED_BY an identity.
#   * rotate_credential: issue a new active credential (rotated_from=parent) then revoke the
#     parent with reason='rotated'. Graph gets a DERIVED_FROM edge child -> parent.
#   * revoke_credential: terminal flip to 'revoked'; CASCADES (see below).


def get_credential(credential_id: str) -> Optional[Dict[str, Any]]:
    """Return the credential node for ``credential_id``, or None if absent."""
    raw = _get_ddb().get_item(
        TableName=AGENT_CREDENTIALS_TABLE,
        Key={"credential_id": _serialize(credential_id)},
        ConsistentRead=True,
    ).get("Item")
    return _deserialize(raw) if raw else None


def mint_credential_id(caller_payload: Optional[Mapping[str, Any]] = None) -> str:
    """Mint an opaque server-only credential id (``CRED-<32 hex>``).

    Unlike ENC-SES / ENC-AGT, credential ids do NOT use the shared monotonic base-36
    counter — a credential handle is secret-adjacent and must not encode issuance order.
    uuid4 gives a collision-free, order-free id. Server-only: callers may never supply it
    (forbidden-field guard, mirroring the ENC-TSK-B99 boundary).
    """
    _assert_no_caller_id(caller_payload, "credential_id")
    return f"{CREDENTIAL_ID_PREFIX}-{uuid.uuid4().hex}"


def issue_credential(
    *,
    agent_identity_id: str,
    rotated_from: str = "",
    caller_payload: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Issue a new active credential owned by ``agent_identity_id`` and persist it.

    ``rotated_from`` (optional) is the parent credential id when this credential is the
    product of a rotation; it drives the graph DERIVED_FROM edge (child -> parent). The
    caller never supplies the credential id. Returns the persisted item.
    """
    _assert_no_caller_id(caller_payload, "credential_id")
    if not agent_identity_id:
        raise ValueError("agent_identity_id is required to issue a credential")
    if not str(agent_identity_id).startswith(AGENT_TYPE_ID_PREFIX):
        raise ValueError(
            f"agent_identity_id must be an {AGENT_TYPE_ID_PREFIX}-NNN id, got {agent_identity_id!r}"
        )

    now = _now_z()
    last_exc: Optional[Exception] = None
    for _ in range(_MINT_MAX_ATTEMPTS):
        credential_id = mint_credential_id()
        item: Dict[str, Any] = {
            "credential_id": credential_id,
            "agent_identity_id": agent_identity_id,
            "issued_at": now,
            "status": "active",
            "revoked_at": "",
            "revoked_reason": "",
            "rotated_from": rotated_from or "",
        }
        try:
            _put_node(AGENT_CREDENTIALS_TABLE, "credential_id", item)
            logger.info(
                "[INFO] Issued credential %s (identity=%s, rotated_from=%s)",
                credential_id, agent_identity_id, rotated_from or "-",
            )
            return item
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                last_exc = exc
                continue  # uuid4 collision is astronomically unlikely — retry regardless
            raise
    raise IdAllocationError(
        f"Failed minting credential id after {_MINT_MAX_ATTEMPTS} attempts: {last_exc}"
    )


def rotate_credential(
    credential_id: str,
    *,
    caller_payload: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Rotate an active credential: issue a successor then revoke the parent.

    Returns ``{"new_credential": {...}, "revoked_parent": {...}}``. The successor's
    ``rotated_from`` points at ``credential_id`` (drives the graph DERIVED_FROM edge). The
    parent is revoked with reason ``'rotated'`` (NON-cascading — a rotation must not reap
    the identity's sessions; only an explicit revoke cascades).

    Raises ValueError if the credential is missing or not currently active.
    """
    _assert_no_caller_id(caller_payload, "credential_id")
    parent = get_credential(credential_id)
    if parent is None:
        raise ValueError(f"Credential {credential_id!r} not found")
    if parent.get("status") != "active":
        raise ValueError(
            f"Credential {credential_id!r} is not rotatable: status={parent.get('status')!r}"
        )

    new_credential = issue_credential(
        agent_identity_id=parent["agent_identity_id"],
        rotated_from=credential_id,
    )
    revoked_parent = _revoke_one(credential_id, reason="rotated")
    logger.info("[INFO] Rotated credential %s -> %s", credential_id, new_credential["credential_id"])
    return {"new_credential": new_credential, "revoked_parent": revoked_parent}


def _revoke_one(credential_id: str, *, reason: str) -> Dict[str, Any]:
    """Conditionally flip a single credential active -> revoked. Idempotent-safe:
    an already-revoked credential returns its current item WITHOUT re-stamping
    revoked_at/revoked_reason (the conditional guards against double-revoke)."""
    ddb = _get_ddb()
    now = _now_z()
    try:
        resp = ddb.update_item(
            TableName=AGENT_CREDENTIALS_TABLE,
            Key={"credential_id": _serialize(credential_id)},
            UpdateExpression="SET #st = :revoked, revoked_at = :now, revoked_reason = :reason",
            ConditionExpression="#st = :active",
            ExpressionAttributeNames={"#st": "status"},
            ExpressionAttributeValues={
                ":revoked": _serialize("revoked"),
                ":active": _serialize("active"),
                ":now": _serialize(now),
                ":reason": _serialize(reason),
            },
            ReturnValues="ALL_NEW",
        )
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            existing = get_credential(credential_id)
            if existing is None:
                raise ValueError(f"Credential {credential_id!r} not found") from exc
            # Already revoked — idempotent no-op (cascade re-entry / concurrent revoke).
            return existing
        raise
    return _deserialize(resp.get("Attributes", {}))


def revoke_credential(
    credential_id: str,
    reason: str = "revoked",
    *,
    caller_payload: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Revoke a credential and CASCADE (ENC-TSK-J04 AC#4).

    The cascade is a DynamoDB-side traversal (DynamoDB is the source of truth; the graph
    edges are a derived read-index that reflects the cascade asynchronously once the
    stream events flow through graph_sync). In one guarded sequence it:

      (a) flips this credential active -> revoked (conditional, no double-revoke);
      (b) retires every live session whose ``credential_id`` == this credential, via the
          existing append-only ``retire_session``; and
      (c) recursively revokes every credential whose ``rotated_from`` == this credential
          (the rotation-lineage descendants), reason ``'cascade:<root>'``.

    Idempotent and cycle-safe: a ``visited`` set guards against rotation cycles (which
    should be impossible given uuid4 parents, but a malformed ``rotated_from`` pointing at
    an ancestor is defended against), and each conditional flip is a no-op on an
    already-revoked credential. Returns a summary of everything reaped.
    """
    _assert_no_caller_id(caller_payload, "credential_id")
    if get_credential(credential_id) is None:
        raise ValueError(f"Credential {credential_id!r} not found")

    revoked: List[str] = []
    retired_sessions: List[str] = []
    skipped_sessions: List[Dict[str, str]] = []
    visited: set = set()

    def _cascade(cred_id: str, reason_for_this: str) -> None:
        if cred_id in visited:  # cycle / diamond guard
            return
        visited.add(cred_id)

        item = _revoke_one(cred_id, reason=reason_for_this)
        # Record only credentials that this call transitioned or that exist in-lineage.
        revoked.append(cred_id)

        # (b) reap sessions bound to this credential.
        for sess in list_sessions(credential_id=cred_id):
            sid = sess.get("session_id", "")
            if not sid or sess.get("status") == "retired":
                continue
            try:
                retire_session(sid)
                retired_sessions.append(sid)
            except ValueError as exc:
                skipped_sessions.append({"session_id": sid, "reason": str(exc)})

        # (c) recurse into rotation descendants (rotated_from == cred_id).
        for child in _credentials_rotated_from(cred_id):
            child_id = child.get("credential_id", "")
            if child_id and child_id not in visited:
                _cascade(child_id, reason_for_this=f"cascade:{credential_id}")

    _cascade(credential_id, reason_for_this=reason)

    summary = {
        "credential_id": credential_id,
        "reason": reason,
        "revoked_credentials": revoked,
        "revoked_count": len(revoked),
        "retired_sessions": retired_sessions,
        "retired_session_count": len(retired_sessions),
        "skipped_sessions": skipped_sessions,
    }
    logger.info("[INFO] Credential revoke cascade: %s", json.dumps(summary, default=str))
    return summary


def _credentials_rotated_from(parent_credential_id: str) -> List[Dict[str, Any]]:
    """Return all credential nodes whose ``rotated_from`` == ``parent_credential_id``."""
    ddb = _get_ddb()
    kwargs: Dict[str, Any] = {
        "TableName": AGENT_CREDENTIALS_TABLE,
        "FilterExpression": (
            "rotated_from = :parent AND NOT begins_with(credential_id, :ctr_pfx)"
        ),
        "ExpressionAttributeValues": {
            ":parent": _serialize(parent_credential_id),
            ":ctr_pfx": _serialize("counter#"),
        },
    }
    items: List[Dict[str, Any]] = []
    scan = ddb.scan(**kwargs)
    items.extend(_deserialize(r) for r in scan.get("Items", []))
    while scan.get("LastEvaluatedKey"):
        scan = ddb.scan(**kwargs, ExclusiveStartKey=scan["LastEvaluatedKey"])
        items.extend(_deserialize(r) for r in scan.get("Items", []))
    return items


def list_credentials(
    *,
    status: Optional[str] = None,
    agent_identity_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Return all credential nodes, excluding counter# sentinel rows (none are minted for
    this table today, but the filter keeps the read uniform with the other stores)."""
    ddb = _get_ddb()
    filter_parts = ["NOT begins_with(credential_id, :ctr_pfx)"]
    expr_names: Dict[str, str] = {}
    expr_values: Dict[str, Any] = {":ctr_pfx": _serialize("counter#")}
    if status:
        filter_parts.append("#st = :status")
        expr_names["#st"] = "status"
        expr_values[":status"] = _serialize(status)
    if agent_identity_id:
        filter_parts.append("agent_identity_id = :aid")
        expr_values[":aid"] = _serialize(agent_identity_id)

    kwargs: Dict[str, Any] = {
        "TableName": AGENT_CREDENTIALS_TABLE,
        "FilterExpression": " AND ".join(filter_parts),
        "ExpressionAttributeValues": expr_values,
    }
    if expr_names:
        kwargs["ExpressionAttributeNames"] = expr_names

    items: List[Dict[str, Any]] = []
    scan = ddb.scan(**kwargs)
    items.extend(_deserialize(r) for r in scan.get("Items", []))
    while scan.get("LastEvaluatedKey"):
        scan = ddb.scan(**kwargs, ExclusiveStartKey=scan["LastEvaluatedKey"])
        items.extend(_deserialize(r) for r in scan.get("Items", []))
    return items
