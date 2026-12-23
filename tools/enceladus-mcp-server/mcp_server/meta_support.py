"""Shared helpers for code-mode meta-tools (search/coordination/context/execute)."""
from __future__ import annotations

import json
import logging
import re
from typing import Any, Dict, List, Optional

from mcp.types import TextContent

from mcp_server.runtime import RUNTIME

logger = logging.getLogger(__name__)

RECORD_CONTEXT_MODES = {"record", "issue", "task", "feature", "lesson"}


def _error_payload(
    code: str,
    message: str,
    retryable: bool = False,
    details: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    if RUNTIME.error_payload is not None:
        return RUNTIME.error_payload(code=code, message=message, retryable=retryable, details=details)
    return {
        "success": False,
        "error": {
            "code": code,
            "message": message,
            "retryable": retryable,
            "details": details or {},
        },
    }


def meta_tool_success(
    tool_name: str,
    *,
    action: str = "",
    result: Any = None,
    mode: str = "",
    steps: Optional[List[Dict[str, Any]]] = None,
    underlying_calls: Optional[List[Dict[str, Any]]] = None,
    warnings: Optional[List[str]] = None,
    metadata: Optional[Dict[str, Any]] = None,
    dry_run: bool = False,
    partial: bool = False,
) -> list[TextContent]:
    payload: Dict[str, Any] = {
        "success": True,
        "interface_mode": RUNTIME.interface_mode,
        "tool": tool_name,
    }
    if action:
        payload["action"] = action
    if mode:
        payload["mode"] = mode
    if result is not None:
        payload["result"] = result
    if steps is not None:
        payload["step_results"] = steps
    payload["dry_run"] = bool(dry_run)
    payload["partial"] = bool(partial)
    payload["underlying_calls"] = underlying_calls or []
    if metadata:
        payload["metadata"] = metadata
    if warnings:
        payload["warnings"] = warnings
    return RUNTIME.result_text(payload)


def meta_tool_error(
    tool_name: str,
    *,
    code: str,
    message: str,
    action: str = "",
    mode: str = "",
    underlying_calls: Optional[List[Dict[str, Any]]] = None,
    details: Optional[Dict[str, Any]] = None,
) -> list[TextContent]:
    payload = _error_payload(code=code, message=message, details=details)
    payload["interface_mode"] = RUNTIME.interface_mode
    payload["tool"] = tool_name
    if action:
        payload["action"] = action
    if mode:
        payload["mode"] = mode
    payload["underlying_calls"] = underlying_calls or []
    return RUNTIME.result_text(payload)

def merge_meta_tool_arguments(args: Dict[str, Any], reserved: set[str]) -> Dict[str, Any]:
    merged: Dict[str, Any] = {}
    raw_args = args.get("arguments")
    if isinstance(raw_args, dict):
        merged.update(raw_args)
    for key, value in args.items():
        if key in reserved or key in merged:
            continue
        merged[key] = value
    return merged


REDACTED_SCI = "[redacted]"


_SCI_TOKEN_RE = re.compile(r"SCI-[0-9A-Za-z]{8,}")


def redact_text(text: Any, arguments: Any = None) -> str:
    """An exception's text with the caller's sci taken out, for the error paths that must say what failed.

    A handler's exception may carry the arguments it was given. The sci passed in ``arguments`` (top level or inside a nested
    ``arguments``) is removed wherever it appears, and so is any token shaped like an SCI. The rest of the text is untouched,
    so what is refused and why does not change."""
    out = str(text)
    secrets: List[str] = []
    stack: List[Any] = [arguments]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            value = item.get("sci")
            if isinstance(value, str) and len(value) >= 4:
                secrets.append(value)
            nested = item.get("arguments")
            if isinstance(nested, dict):
                stack.append(nested)
    for value in secrets:
        out = out.replace(value, REDACTED_SCI)
    return _SCI_TOKEN_RE.sub(REDACTED_SCI, out)


def echo_arguments(tool: Any, arguments: Any) -> Any:
    """The arguments as they are echoed back in a step's ``resolved_calls`` / ``underlying_calls``.

    Almost every tool echoes its arguments whole, except that a ``sci`` is shown as "[redacted]" for every tool
    (the call itself is untouched). github_commit_create (ENC-TSK-T66-0O) carries file content and a commit
    message: echoing them would double the caller's context for nothing and put content in a place it need not be, so the
    echo keeps the names and the sizes only. The call itself is untouched."""
    if not isinstance(arguments, dict):
        return arguments
    has_sci = arguments.get("sci") not in (None, "")
    if tool != "github_commit_create" and not has_sci:
        return arguments  # echoed exactly as before: the same object
    out = dict(arguments)
    # A Session Claim ID is a bearer secret of the calling session: it goes to the backend as given and never comes
    # back in the echo (ENC-TSK-T66-0P). The governance hash and every other argument are echoed unchanged.
    if has_sci:
        out["sci"] = REDACTED_SCI
    if tool != "github_commit_create":
        return out
    # github_commit_create carries file content and a commit message, and a wrong-shaped call may put them anywhere:
    # under a misspelled name, as the wrong type, inside a file entry's unknown key. So the echo is an allow-list: a name
    # the action declares, with a short scalar value, is shown; everything else is shown as its name and kind only.
    # ENC-TSK-T66-0Y: this closes the holes a marker walk found (files as a string, message as an object, unknown names).
    declared = {"governance_hash", "record_id", "provider", "branch", "base_sha", "revert_of", "sci"}
    shown_args: Dict[str, Any] = {}
    for key, value in out.items():
        if key == "files":
            continue
        if key == "message":
            shown_args[key] = {"chars": len(value)} if isinstance(value, str) else {"type": _kind(value)}
        elif key in declared and (value is None or isinstance(value, (bool, int)) or (isinstance(value, str) and len(value) <= 200)):
            shown_args[key] = value
        else:
            shown_args[key] = {"not_echoed": _kind(value)}
    files = out.get("files")
    if isinstance(files, list):
        shown: List[Any] = []
        for f in files:
            if isinstance(f, dict):
                item: Dict[str, Any] = {"path": f.get("path") if isinstance(f.get("path"), str) and len(f["path"]) <= 300 else {"type": _kind(f.get("path"))}}
                if f.get("delete") is True:
                    item["delete"] = True
                else:
                    for key in ("content", "content_base64"):
                        if key in f:
                            item[key + "_chars"] = len(f[key]) if isinstance(f[key], str) else {"type": _kind(f[key])}
                if f.get("mode") in ("100644", "100755"):
                    item["mode"] = f.get("mode")
                extra = sorted(k for k in f if k not in ("path", "content", "content_base64", "delete", "mode"))
                if extra:
                    item["other_names"] = [str(k)[:40] for k in extra[:12]]
                shown.append(item)
            else:
                shown.append("(not an object)")
        shown_args["files"] = shown
    elif "files" in out:
        shown_args["files"] = {"not_echoed": _kind(files)}
    return shown_args


def _kind(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    return {str: "string", list: "array", dict: "object"}.get(type(value), type(value).__name__)


def raw_call_summary(raw_call: Dict[str, Any], *, status_override: str = "") -> Dict[str, Any]:
    summary: Dict[str, Any] = {
        "tool": raw_call.get("tool"),
        "status": status_override or raw_call.get("status") or "unknown",
    }
    arguments = raw_call.get("arguments")
    if isinstance(arguments, dict) and arguments:
        summary["arguments"] = echo_arguments(raw_call.get("tool"), arguments)
    error_code = str(raw_call.get("error_code") or "").strip()
    if error_code:
        summary["error_code"] = error_code
    return summary


def result_metadata(payload: Any) -> Dict[str, Any]:
    if not isinstance(payload, dict):
        return {}

    metadata: Dict[str, Any] = {}
    if payload.get("next_cursor") is not None:
        metadata["next_cursor"] = payload.get("next_cursor")
    pagination = payload.get("pagination")
    if metadata.get("next_cursor") is None and isinstance(pagination, dict):
        if pagination.get("next_cursor") is not None:
            metadata["next_cursor"] = pagination.get("next_cursor")
    for key in ("count", "match_count", "total_count"):
        if payload.get(key) is not None:
            metadata[key] = payload.get(key)
    if isinstance(payload.get("budget"), dict):
        metadata["budget"] = payload.get("budget")
    if isinstance(payload.get("warnings"), list) and payload.get("warnings"):
        metadata["warnings"] = payload.get("warnings")
    # ENC-TSK-Q15 (O3.2): lift the census-only fields (a plain list payload
    # never carries these, so this is a strict addition -- byte-identical
    # metadata for non-census payloads).
    if payload.get("exhausted") is not None:
        metadata["exhausted"] = payload.get("exhausted")
    if payload.get("count_truncated") is not None:
        metadata["count_truncated"] = payload.get("count_truncated")
    if payload.get("excluded_types") is not None:
        metadata["excluded_types"] = payload.get("excluded_types")
    return metadata


async def best_effort_raw_tool(
    tool_name: str,
    tool_args: Dict[str, Any],
    *,
    underlying_calls: List[Dict[str, Any]],
    warnings: List[str],
    warning_label: str,
) -> Any:
    try:
        raw_call = await RUNTIME.invoke_raw_tool(tool_name, tool_args)
    except PermissionError as exc:
        warnings.append(redact_text(exc, tool_args))
        return None
    except Exception as exc:
        warnings.append(f"{warning_label}: {redact_text(exc, tool_args)}")
        return None

    underlying_calls.append(raw_call_summary(raw_call))
    if raw_call["status"] != "success":
        warnings.append(
            f"{warning_label}: {raw_call.get('error_code') or 'tool_error'}"
        )
        return None
    return raw_call["payload"]
