"""Feed corpus pagination for GET /api/v1/feed/corpus (ENC-TSK-L23 / FTR-127)."""

from __future__ import annotations

import base64
import json
import logging
import re
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import cursor_codec  # noqa: E402

logger = logging.getLogger(__name__)

DEFAULT_LIMIT = 50
MAX_LIMIT = 200
VALID_SORTS = {
    "updated_at_desc",
    "record_id_asc",
    "title_asc",
    "status_asc",
    "priority_asc",
}

_FACET_FIELDS = ("record_type", "status", "priority", "project_id")


def _clamp_limit(raw: Any) -> int:
    try:
        value = int(str(raw or DEFAULT_LIMIT))
    except (TypeError, ValueError):
        value = DEFAULT_LIMIT
    return max(1, min(MAX_LIMIT, value))


def _split_csv(raw: Any) -> List[str]:
    if raw is None:
        return []
    return [part.strip().lower() for part in str(raw).split(",") if part.strip()]


def parse_corpus_query(qs: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "limit": _clamp_limit(qs.get("limit")),
        "cursor": str(qs.get("cursor") or "").strip(),
        "sort": str(qs.get("sort") or "updated_at_desc").strip().lower(),
        "q": str(qs.get("q") or "").strip().lower(),
        "record_type": _split_csv(qs.get("record_type")),
        "status": _split_csv(qs.get("status")),
        "project_id": _split_csv(qs.get("project_id")),
        "priority": _split_csv(qs.get("priority")),
    }


CURSOR_SCOPE = "feed_query:v1"
_CURSOR_FILTER_KEYS = ("sort", "q", "record_type", "project_id", "status", "priority", "source")


def cursor_filter(query: Optional[Mapping[str, Any]]) -> Optional[Dict[str, str]]:
    """Filter binding for signed cursors: a cursor minted for one filter/sort is refused for another."""
    if not query:
        return None
    return {k: str(query.get(k) or "") for k in _CURSOR_FILTER_KEYS if query.get(k)} or None


def _legacy_cursor(sort_value: str, record_key: str) -> str:
    payload = {"sort_value": sort_value, "record_key": record_key}
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def encode_cursor(sort_value: str, record_key: str, filter_value: Any = None) -> str:
    """Mint a signed v1 cursor (DVP-TSK-919); falls back to the legacy unsigned form only when no key is configured."""
    key = json.dumps([sort_value, record_key], separators=(",", ":"), ensure_ascii=False)
    return cursor_codec.encode(key, CURSOR_SCOPE, filter_value) or _legacy_cursor(sort_value, record_key)


def _decode_legacy(raw: str) -> Optional[Tuple[str, str]]:
    try:
        padded = raw + "=" * (-len(raw) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        sort_value = str(payload.get("sort_value") or "")
        record_key = str(payload.get("record_key") or "")
        if not record_key:  # ENC-ISS-903: an empty sort_value is valid (see decode_cursor)
            return None
        return sort_value, record_key
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError, TypeError, AttributeError):
        return None


def decode_cursor(raw: str, filter_value: Any = None) -> Optional[Tuple[str, str]]:
    """Verify and decode a cursor; None means invalid (callers answer 400 cursor_invalid).

    Signed v1 cursors are verified (tag, expiry, scope, filter). The unsigned v0 form is accepted only
    inside the migration window ending cursor_codec.V0_ACCEPTANCE_END_MS.
    """
    if not raw:
        return None
    try:
        key, version = cursor_codec.decode(raw, CURSOR_SCOPE, filter_value)
    except cursor_codec.CursorInvalid:
        return None
    if version == 0:
        return _decode_legacy(key)
    try:
        sort_value, record_key = json.loads(key)
        # ENC-ISS-903: an empty sort_value is legitimate (a row with no updated_at/created_at sorts last, and
        # encode_cursor mints a cursor for it). Only the record_key is required, or the server rejects its own cursor.
        return (str(sort_value or ""), str(record_key)) if record_key else None
    except (ValueError, TypeError):
        return None


def _sort_key(entry: Mapping[str, Any], sort: str) -> Tuple:
    if sort == "record_id_asc":
        primary = str(entry.get("record_id") or "").lower()
    elif sort == "title_asc":
        primary = str(entry.get("title") or "").lower()
    elif sort == "status_asc":
        primary = str((entry.get("attrs") or {}).get("status") or "").lower()
    elif sort == "priority_asc":
        primary = str((entry.get("attrs") or {}).get("priority") or "").lower()
    else:
        primary = str(entry.get("updated_at") or "")
        sort = "updated_at_desc"
    record_key = str(entry.get("record_key") or "")
    if sort == "updated_at_desc":
        return (primary, record_key)
    return (primary, record_key)


def sort_entries(entries: Sequence[Mapping[str, Any]], sort: str) -> List[Dict[str, Any]]:
    normalized_sort = sort if sort in VALID_SORTS else "updated_at_desc"
    if normalized_sort == "updated_at_desc":
        ordered = sorted(
            entries,
            key=lambda entry: (
                str(entry.get("updated_at") or ""),
                str(entry.get("record_key") or ""),
            ),
            reverse=True,
        )
    else:
        ordered = sorted(entries, key=lambda entry: _sort_key(entry, normalized_sort))
    result: List[Dict[str, Any]] = []
    for entry in ordered:
        row = dict(entry)
        row["sort_value"] = _sort_key(row, normalized_sort)[0]
        result.append(row)
    return result


def _matches_filters(entry: Mapping[str, Any], query: Mapping[str, Any]) -> bool:
    needle = str(query.get("q") or "")
    if needle:
        hay = f"{entry.get('record_id', '')} {entry.get('title', '')}".lower()
        if needle not in hay:
            return False

    attrs = entry.get("attrs") or {}
    for field, values in (
        ("record_type", query.get("record_type")),
        ("status", query.get("status")),
        ("project_id", query.get("project_id")),
        ("priority", query.get("priority")),
    ):
        selected = values or []
        if not selected:
            continue
        actual = str(entry.get(field if field != "priority" else "record_type") or "")
        if field == "status":
            actual = str(attrs.get("status") or "").lower()
        elif field == "priority":
            actual = str(attrs.get("priority") or "").lower()
        elif field == "record_type":
            actual = str(entry.get("record_type") or "").lower()
        elif field == "project_id":
            actual = str(entry.get("project_id") or "").lower()
        if actual not in selected:
            return False
    return True


def compute_facets(entries: Iterable[Mapping[str, Any]]) -> Dict[str, Dict[str, int]]:
    facets: Dict[str, Dict[str, int]] = {field: {} for field in _FACET_FIELDS}
    for entry in entries:
        attrs = entry.get("attrs") or {}
        pairs = {
            "record_type": str(entry.get("record_type") or "unknown"),
            "status": str(attrs.get("status") or "unknown"),
            "priority": str(attrs.get("priority") or "unknown"),
            "project_id": str(entry.get("project_id") or "unknown"),
        }
        for field, value in pairs.items():
            bucket = facets[field]
            bucket[value] = bucket.get(value, 0) + 1
    return facets


def paginate_corpus(
    entries: Sequence[Mapping[str, Any]],
    query: Mapping[str, Any],
) -> Dict[str, Any]:
    sort = str(query.get("sort") or "updated_at_desc")
    if sort not in VALID_SORTS:
        sort = "updated_at_desc"

    filtered = [dict(entry) for entry in entries if _matches_filters(entry, query)]
    sorted_rows = sort_entries(filtered, sort)
    facets = compute_facets(sorted_rows)

    cursor = decode_cursor(str(query.get("cursor") or ""), cursor_filter(query))
    start_index = 0
    if cursor is not None:
        cursor_sort, cursor_key = cursor
        found = False
        for idx, row in enumerate(sorted_rows):
            if str(row.get("record_key") or "") == cursor_key:
                start_index = idx + 1
                found = True
                break
        if not found:
            # ENC-ISS-711: the corpus cache is per-container and rebuilt at
            # container-local times, so a continuation request can land on a
            # container whose ordering does not contain the cursor's exact
            # record_key. Restarting from the top silently re-serves the head
            # and permanently drops the band between the two orderings (the
            # observed Feed recency-band hole). Resume ORDER-POSITIONALLY
            # instead: the first row strictly after the cursor's
            # (sort_value, record_key) under the active sort. Every sort's
            # comparator is the (primary, record_key) tuple (see sort_entries),
            # which is exactly what the cursor carries.
            cursor_pos = (cursor_sort, cursor_key)
            start_index = len(sorted_rows)
            for idx, row in enumerate(sorted_rows):
                row_pos = (
                    str(row.get("sort_value") or ""),
                    str(row.get("record_key") or ""),
                )
                is_after = row_pos < cursor_pos if sort == "updated_at_desc" else row_pos > cursor_pos
                if is_after:
                    start_index = idx
                    break
            logger.warning(
                "corpus cursor record_key=%s absent from this container's cache; "
                "order-seek resumed at index %d/%d sort=%s (ENC-ISS-711)",
                cursor_key,
                start_index,
                len(sorted_rows),
                sort,
            )

    limit = int(query.get("limit") or DEFAULT_LIMIT)
    page = sorted_rows[start_index : start_index + limit]
    next_cursor = None
    if start_index + limit < len(sorted_rows) and page:
        last = page[-1]
        next_cursor = encode_cursor(
            str(last.get("sort_value") or ""), str(last.get("record_key") or ""), cursor_filter(query)
        )

    public_items = []
    for row in page:
        item = {
            "record_id": row.get("record_id"),
            "record_type": row.get("record_type"),
            "project_id": row.get("project_id"),
            "title": row.get("title"),
            "updated_at": row.get("updated_at"),
            "source": row.get("source"),
            "record_key": row.get("record_key"),
            "attrs": row.get("attrs") or {},
        }
        # ENC-TSK-Q34 (AC-2): carry version_seq so the client can seed its
        # per-space delta cursors (tracker vs document counters) instead of
        # healing from since=0 on every load.
        if row.get("version_seq") is not None:
            item["version_seq"] = row.get("version_seq")
        public_items.append(item)

    return {
        "items": public_items,
        "next_cursor": next_cursor,
        "facets": facets,
        "total_matches": len(sorted_rows),
        "sort": sort,
    }


def tracker_record_key(project_id: str, record_id: str) -> str:
    return f"tracker:{project_id}:{record_id}"


def document_record_key(document_id: str) -> str:
    return f"document::{document_id}"


def build_tracker_entry(
    record_type: str,
    record_id: str,
    project_id: str,
    title: str,
    updated_at: Optional[str],
    attrs: Mapping[str, Any],
    version_seq: Optional[int] = None,
) -> Dict[str, Any]:
    entry = {
        "record_id": record_id,
        "record_type": record_type,
        "project_id": project_id,
        "title": title or record_id,
        "updated_at": updated_at,
        "source": "tracker",
        "record_key": tracker_record_key(project_id, record_id),
        "attrs": dict(attrs),
    }
    if version_seq is not None:
        entry["version_seq"] = int(version_seq)
    return entry


# ENC-TSK-P72: document_api keeps its version_seq counter as a sentinel row in
# DOCUMENTS_TABLE itself. It is bookkeeping, not a document.
DOCUMENT_COUNTER_SENTINEL_ID = "__COUNTER__VERSION_SEQ__"
# ENC-ISS-903: ENC-TSK-S28's atomic commit writes audit and idempotency rows into DOCUMENTS_TABLE, keyed by these
# document_id prefixes. Every other consumer already skips them (_S28_META_PREFIXES in feed_publisher, graph_sync,
# opensearch_indexer, ...). They have no updated_at, so in the corpus they sorted last with an empty sort value.
S28_META_PREFIXES = ("audit#", "idem#")


def is_document_counter_row(item: Mapping[str, Any]) -> bool:
    """Bookkeeping rows that must never surface as documents: the counter sentinel (ENC-TSK-Q34 AC-5) and the
    S28 audit#/idem# rows (ENC-ISS-903). Used by build_document_entry (corpus) and the document delta."""
    document_id = str(item.get("document_id") or "").strip()
    record_type = str(item.get("record_type") or "").strip().lower()
    return (
        document_id == DOCUMENT_COUNTER_SENTINEL_ID
        or record_type == "counter"
        or document_id.startswith(S28_META_PREFIXES)
    )


def coerce_version_seq(raw: Any) -> Optional[int]:
    if raw is None or isinstance(raw, bool):
        return None
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        return None
    return value if value > 0 else None


def build_document_entry(item: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    document_id = str(item.get("document_id") or "").strip()
    if not document_id or is_document_counter_row(item):
        return None
    status = str(item.get("status") or "active").lower()
    if status in {"deleted", "archived"}:
        return None
    keywords = item.get("keywords") or []
    tags = [str(tag).strip() for tag in keywords if str(tag).strip()]
    attrs = {
        "status": status,
        "tags": tags,
        "document_subtype": str(item.get("document_subtype") or "general"),
    }
    subtypepattern = str(item.get("subtypepattern") or "").strip()
    if subtypepattern:
        attrs["subtypepattern"] = subtypepattern
    entry = {
        "record_id": document_id,
        "record_type": "document",
        "project_id": str(item.get("project_id") or ""),
        "title": str(item.get("title") or document_id),
        "updated_at": item.get("updated_at") or item.get("created_at"),
        "source": "document",
        "record_key": document_record_key(document_id),
        "attrs": attrs,
    }
    # Document version_seq comes from the DOCUMENTS_TABLE counter, a sequence
    # space independent of the tracker counter (ENC-TSK-Q34).
    version_seq = coerce_version_seq(item.get("version_seq"))
    if version_seq is not None:
        entry["version_seq"] = version_seq
    return entry


def normalize_str_list(value: Any, record_id: str = "", field: str = "") -> List[str]:
    """ENC-TSK-P60 (ENC-ISS-714): list fields must ALWAYS be arrays.

    A record whose components/tags reached DynamoDB as a plain string crashes
    the PWA's ChipRow (`n.map is not a function`). Coerce a string to a
    one-element list and WARN with the record id so the offending record is
    identifiable in CloudWatch; tolerate any other shape as an empty list.
    """
    if isinstance(value, str):
        cleaned = value.strip()
        if cleaned and record_id:
            logger.warning(
                "feed corpus: %s.%s stored as STRING (%r) — coerced to one-element list (ENC-ISS-714)",
                record_id,
                field,
                cleaned,
            )
        return [cleaned] if cleaned else []
    if isinstance(value, (list, tuple, set)):
        return [str(item).strip() for item in value if str(item).strip()]
    return []


# ENC-TSK-T05 (ENC-PLN-108 W2.6): the two scopes one row contract serves. build_tracker_entry is the only row
# builder; the scope decides only WHICH optional attributes are present, never the row's shape.
LENS_SCOPE_CORPUS = "corpus"  # corpus rows and /feed/delta rows: no lifecycle timestamps (ruling D-26)
LENS_SCOPE_PLAN = "plan"  # the plan-scoped read (/feed/plan-scope): the three lifecycle timestamps ride the row
LENS_SCOPES = (LENS_SCOPE_CORPUS, LENS_SCOPE_PLAN)

# Present at plan scope only. Never on a corpus or delta row (D-26): measured against the live corpus these three are
# about 89 percent of the widening's cost (about 793 KiB of 927 KiB).
LIFECYCLE_TIMESTAMP_ATTRS = ("created_at", "first_checked_out_at", "closed_at")

# ENC-TSK-T46 (ENC-ISS-933, DOC-AE30A50B5D31 section 9, D-1a): io's ruling on Q-1 (2026-12-22) narrows D-26 for PLAN
# rows only. A plan row carries created_at at EVERY scope, so the Plans page can order the device copy with no read.
# About 219 rows x 40 B, about 9 KB of the 4.8 MB seed. Task, issue, feature, lesson and document rows keep D-26.
PLAN_CORPUS_TIMESTAMP_ATTRS = ("created_at",)

# ENC-TSK-T55 (io, 2026-12-22, "fix tooltips now"): the Plans tooltip's Checkouts and Arc lines. On TASK rows at plan
# scope only, each present only when the record carries it: transition_type a non-empty string, checkout_count an
# integer of 0 or more. Both come from the record the plan-scope read already loads, so they cost no read; the corpus
# and delta rows never carry them (D-26 / D-30 seed size).
PLAN_SCOPE_TASK_FACT_ATTRS = ("checkout_count", "transition_type")

# ENC-TSK-V20: a superseded task has no closed_at; this is where its bar on the Plans page ends. TASK rows at plan scope
# only, when the record carries it, for the same reasons as the facts above.
PLAN_SCOPE_TASK_TIMESTAMP_ATTRS = ("superseded_at",)


def lens_attrs(
    record_type: str,
    record_id: str,
    record: Mapping[str, Any],
    scope: str = LENS_SCOPE_CORPUS,
) -> Dict[str, Any]:
    """ENC-TSK-S97-0A (ENC-PLN-108 W2.1, DOC-5E1E205FA664 section 5.3, rulings D-26/D-27/D-28), scoped by ENC-TSK-T05.

    The attributes the Plans page reads. At the default CORPUS scope exactly three, each omitted when empty:

      objectives_set  PLAN rows only, in the plan's STORED order (never sorted or de-duplicated here).
      parent          TASK rows only: the resolver's precedence step 2 derives wave membership from parent pointers.
      wave            TASK rows only: the optional wave field (W1.6); absent on every record until it is written.

    Since ENC-TSK-T46 (DOC-AE30A50B5D31 D-1a, io's Q-1 ruling) a PLAN row also carries created_at at every scope, so
    the device copy orders plans with no read. That is the only exception to the next paragraph.

    created_at, first_checked_out_at and closed_at are NOT on a corpus or delta row (D-26): they are about 89 percent
    of the widening's cost (about 793 KiB of 927 KiB). They reach the Plans page through the plan-scoped read
    (ENC-TSK-T05), which asks for LENS_SCOPE_PLAN. At that scope the same three attributes above are present and, on
    plan and task rows, each of the three timestamps is added when the record carries a non-empty value. Since
    ENC-TSK-T55 a TASK row at plan scope also carries checkout_count and transition_type when the record has them
    (PLAN_SCOPE_TASK_FACT_ATTRS), and since ENC-TSK-V20 superseded_at. One row contract, two scopes: the scope selects which attributes are present, never
    a different row shape.

    The corpus builder, the /feed/delta builder and the plan-scoped read all call this, so the paths cannot drift. The
    default is the corpus scope on purpose: a caller that does not ask for the timestamps never gets them.
    """
    if scope not in LENS_SCOPES:
        raise ValueError(f"unknown lens scope {scope!r}; expected one of {LENS_SCOPES}")
    out: Dict[str, Any] = {}
    if record_type == "plan":
        objectives = normalize_str_list(record.get("objectives_set"), record_id, "objectives_set")
        if objectives:
            out["objectives_set"] = objectives
        # ENC-TSK-T46 (D-1a): plan rows only, at every scope. See PLAN_CORPUS_TIMESTAMP_ATTRS.
        for key in PLAN_CORPUS_TIMESTAMP_ATTRS:
            value = record.get(key)
            if isinstance(value, str) and value.strip():
                out[key] = value.strip()
    elif record_type == "task":
        parent = record.get("parent")
        if isinstance(parent, str) and parent.strip():
            out["parent"] = parent.strip()
        wave = record.get("wave")
        if isinstance(wave, str) and wave.strip():
            out["wave"] = wave.strip()
    if scope == LENS_SCOPE_PLAN and record_type in ("plan", "task"):
        for key in LIFECYCLE_TIMESTAMP_ATTRS:
            value = record.get(key)
            if isinstance(value, str) and value.strip():
                out[key] = value.strip()
    if scope == LENS_SCOPE_PLAN and record_type == "task":
        # ENC-TSK-T55: see PLAN_SCOPE_TASK_FACT_ATTRS. A bool is an int in Python and is never a count.
        count = record.get("checkout_count")
        if isinstance(count, int) and not isinstance(count, bool) and count >= 0:
            out["checkout_count"] = count
        arc = record.get("transition_type")
        if isinstance(arc, str) and arc.strip():
            out["transition_type"] = arc.strip()
        for key in PLAN_SCOPE_TASK_TIMESTAMP_ATTRS:
            value = record.get(key)
            if isinstance(value, str) and value.strip():
                out[key] = value.strip()
    return out


def build_tracker_entries_from_records(
    tasks: Sequence[Mapping[str, Any]],
    issues: Sequence[Mapping[str, Any]],
    features: Sequence[Mapping[str, Any]],
    lessons: Sequence[Mapping[str, Any]],
    plans: Sequence[Mapping[str, Any]],
    lens_scope: str = LENS_SCOPE_CORPUS,
) -> List[Dict[str, Any]]:
    """The one row builder for tracker records. `lens_scope` (ENC-TSK-T05) is the only thing that varies between the
    corpus and the plan-scoped read: see lens_attrs. The default keeps every existing caller on the corpus scope."""
    if lens_scope not in LENS_SCOPES:
        raise ValueError(f"unknown lens scope {lens_scope!r}; expected one of {LENS_SCOPES}")
    entries: List[Dict[str, Any]] = []

    def append_many(records: Sequence[Mapping[str, Any]], record_type: str, id_key: str) -> None:
        for record in records:
            record_id = str(record.get(id_key) or "")
            if not record_id:
                continue
            attrs = {
                "status": record.get("status"),
                "priority": record.get("priority"),
                "category": record.get("category"),
            }
            if record_type == "issue":
                attrs["severity"] = record.get("severity")
            # ENC-TSK-P60: list fields always arrays; checkout_state feeds the
            # client-side checkout_state filter (Home awaiting-checkout link).
            components = normalize_str_list(record.get("components"), record_id, "components")
            if components:
                attrs["components"] = components
            tags = normalize_str_list(record.get("tags"), record_id, "tags")
            if tags:
                attrs["tags"] = tags
            checkout_state = record.get("checkout_state")
            if checkout_state:
                attrs["checkout_state"] = checkout_state
            # ENC-TSK-S97-0A: objectives_set (plans), parent and wave (tasks). Nothing else.
            attrs.update(lens_attrs(record_type, record_id, record, lens_scope))
            entries.append(
                build_tracker_entry(
                    record_type,
                    record_id,
                    str(record.get("project_id") or ""),
                    str(record.get("title") or record_id),
                    record.get("updated_at"),
                    attrs,
                    coerce_version_seq(record.get("version_seq")),
                )
            )

    append_many(tasks, "task", "task_id")
    append_many(issues, "issue", "issue_id")
    append_many(features, "feature", "feature_id")
    append_many(lessons, "lesson", "lesson_id")
    append_many(plans, "plan", "plan_id")
    return entries
