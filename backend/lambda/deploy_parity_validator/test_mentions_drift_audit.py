"""Unit tests for mentions_drift_audit (ENC-TSK-G43 / ENC-FTR-098 AC-7).

Run from backend/lambda/deploy_parity_validator/:
    python -m pytest test_mentions_drift_audit.py -v

The audit imports mentions_extraction.py at runtime, copied into the build
artifact via .build_extras. The tests place a sibling copy of that module
on sys.path before importing lambda_function so the local pytest run resolves
the same symbols the deployed Lambda would.
"""
from __future__ import annotations

import os
import sys
import types
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import patch

import pytest


_HERE = Path(__file__).resolve().parent
_REPO_ROOT = _HERE.parents[2]
_GRAPH_SYNC = _REPO_ROOT / "backend" / "lambda" / "graph_sync"
sys.path.insert(0, str(_GRAPH_SYNC))
sys.path.insert(0, str(_HERE))

import lambda_function as lf  # noqa: E402  (sys.path set above)


# ---------------------------------------------------------------------------
# _load_mentions_helpers — proves .build_extras-style import resolves
# ---------------------------------------------------------------------------

class TestLoadMentionsHelpers:
    def test_returns_three_handles(self):
        prose, extract, strip = lf._load_mentions_helpers()
        assert isinstance(prose, dict)
        assert callable(extract)
        assert callable(strip)

    def test_prose_fields_match_live_path(self):
        # Sanity guard: the audit must read the exact same allowlist
        # graph_sync uses on the live reconciler path.
        prose, _, _ = lf._load_mentions_helpers()
        assert "task" in prose and "title" in prose["task"]
        assert "issue" in prose and "hypothesis" in prose["issue"]


# ---------------------------------------------------------------------------
# _expected_mentions_for — extractor parity
# ---------------------------------------------------------------------------

class TestExpectedMentionsFor:
    def setup_method(self):
        self.prose, self.extract, self.strip = lf._load_mentions_helpers()

    def test_extracts_governed_ids_from_description(self):
        record = {
            "title": "Fix ENC-TSK-G43 audit",
            "description": "Depends on ENC-FTR-098 and DOC-ABCDEF012345.",
            "intent": "",
        }
        out = lf._expected_mentions_for(
            "task", "ENC-TSK-G99", record, self.prose, self.extract, self.strip,
        )
        assert "ENC-TSK-G43" in out
        assert "ENC-FTR-098" in out
        assert "DOC-ABCDEF012345" in out

    def test_drops_self_mention(self):
        record = {"title": "ENC-TSK-G99 self", "description": ""}
        out = lf._expected_mentions_for(
            "task", "ENC-TSK-G99", record, self.prose, self.extract, self.strip,
        )
        assert "ENC-TSK-G99" not in out

    def test_skips_unknown_record_type(self):
        out = lf._expected_mentions_for(
            "alien_type", "ENC-TSK-G99", {"title": "ENC-TSK-G43"},
            self.prose, self.extract, self.strip,
        )
        assert out == set()

    def test_strips_code_fences_before_extraction(self):
        record = {
            "title": "x",
            "description": "real ENC-TSK-G43\n```\nfake ENC-TSK-XXX\n```\n",
            "intent": "",
        }
        out = lf._expected_mentions_for(
            "task", "ENC-TSK-G99", record, self.prose, self.extract, self.strip,
        )
        assert "ENC-TSK-G43" in out
        assert "ENC-TSK-XXX" not in out

    def test_non_string_field_skipped(self):
        record = {"title": "x", "description": ["not", "a", "string"], "intent": ""}
        out = lf._expected_mentions_for(
            "task", "ENC-TSK-G99", record, self.prose, self.extract, self.strip,
        )
        assert out == set()


# ---------------------------------------------------------------------------
# _current_mentions_for — graphsearch HTTP client
# ---------------------------------------------------------------------------

class TestCurrentMentionsFor:
    def test_returns_none_when_url_unset(self):
        with patch.object(lf, "GRAPHSEARCH_URL", ""), \
             patch.object(lf, "TRACKER_API_URL", ""):
            assert lf._current_mentions_for("ENC-TSK-G99") is None

    def test_reads_only_edges_that_start_at_the_record(self):
        # The live graphsearch shape. Inbound edges are other records' mentions.
        body = {
            "nodes": [{"record_id": "ENC-TSK-G99"}, {"record_id": "ENC-TSK-G43"},
                      {"record_id": "DOC-ABCDEF012345"}],
            "edges": [
                {"start": "ENC-TSK-G99", "end": "ENC-TSK-G43", "type": "MENTIONS"},
                {"start": "DOC-ABCDEF012345", "end": "ENC-TSK-G99", "type": "MENTIONS"},
            ],
        }
        with patch.object(lf, "GRAPHSEARCH_URL", "https://api.example/gs"), \
             patch.object(lf, "_http", return_value=(200, body)):
            assert lf._current_mentions_for("ENC-TSK-G99") == {"ENC-TSK-G43"}

    def test_record_id_is_url_encoded(self):
        with patch.object(lf, "GRAPHSEARCH_URL", "https://api.example/gs"), \
             patch.object(lf, "_http", return_value=(200, {"edges": []})) as http:
            lf._current_mentions_for("a#b", "devops")
        url = http.call_args.args[1]
        assert "record_id=a%23b" in url and "edge_types=MENTIONS" in url

    def test_returns_none_on_http_error(self):
        with patch.object(lf, "GRAPHSEARCH_URL", "https://api.example/gs"), \
             patch.object(lf, "_http", return_value=(503, {"error": "down"})):
            assert lf._current_mentions_for("ENC-TSK-G99") is None

    def test_falls_back_to_tracker_api_url(self):
        captured: Dict[str, Any] = {}

        def fake_http(method: str, url: str, **kw):
            captured["url"] = url
            return 200, {"edges": []}

        with patch.object(lf, "GRAPHSEARCH_URL", ""), \
             patch.object(lf, "TRACKER_API_URL", "https://tracker.example/api/v1/tracker"), \
             patch.object(lf, "_http", side_effect=fake_http):
            lf._current_mentions_for("ENC-TSK-G99")
        assert captured["url"].startswith("https://tracker.example/api/v1/tracker/graphsearch")


# ---------------------------------------------------------------------------
# _emit_drift_iss
# ---------------------------------------------------------------------------

class TestEmitDriftIss:
    def test_returns_none_when_tracker_url_unset(self):
        with patch.object(lf, "TRACKER_API_URL", ""):
            out = lf._emit_drift_iss("2026-04-27T00:00:00Z", 100, 5, [])
        assert out is None

    def test_posts_with_threshold_metadata(self):
        captured: Dict[str, Any] = {}

        def fake_http(method: str, url: str, body=None, **kw):
            captured["method"] = method
            captured["url"] = url
            captured["body"] = body
            # tracker_mutation create returns {"success": True, "record_id": ..., "created_at": ...}.
            return 201, {"success": True, "record_id": "ENC-ISS-XXX", "created_at": "2026-04-27T00:00:00Z"}

        divergent = [{"record_id": "ENC-TSK-A", "record_type": "task",
                      "missing": ["ENC-TSK-B01"], "extra": []}]
        with patch.object(lf, "TRACKER_API_URL", "https://api.example/v1/tracker"), \
             patch.object(lf, "_http", side_effect=fake_http):
            new_id = lf._emit_drift_iss("2026-04-27T00:00:00Z", 100, 5, divergent)
        assert new_id == "ENC-ISS-XXX"
        assert captured["method"] == "POST"
        # tracker_mutation route is POST /api/v1/tracker/{project}/{type}.
        assert captured["url"].endswith("/enceladus/issue")
        # record_type is implied by the URL; body must NOT contain it (tracker_mutation
        # rejects redundant fields). Schema requires title + description + evidence.
        assert "record_type" not in captured["body"]
        assert captured["body"]["category"] == "bug"
        assert captured["body"]["source"] == "mentions_drift_audit"
        assert "5/100" in captured["body"]["title"]
        # Issue creation requires a non-empty evidence list with description
        # and steps_to_duplicate per tracker_mutation issue schema.
        ev = captured["body"]["evidence"]
        assert isinstance(ev, list) and len(ev) >= 1
        assert ev[0]["description"]
        assert isinstance(ev[0]["steps_to_duplicate"], list)
        assert len(ev[0]["steps_to_duplicate"]) >= 1

    def test_returns_none_on_non_2xx(self):
        with patch.object(lf, "TRACKER_API_URL", "https://api.example/v1/tracker"), \
             patch.object(lf, "_http", return_value=(500, {"error": "boom"})):
            assert lf._emit_drift_iss("ts", 10, 1, []) is None


# ---------------------------------------------------------------------------
# _run_mentions_drift_audit — end-to-end with stubbed sample + graphsearch
# ---------------------------------------------------------------------------

def _make_sample(records: List[Tuple[str, str, Dict[str, Any]]]):
    def _stub(_per_type_limit: int):
        return list(records)
    return _stub


class TestRunMentionsDriftAudit:
    def test_zero_divergence_does_not_emit_iss(self):
        sample = [
            ("task", "ENC-TSK-A01", {"title": "see ENC-TSK-B01", "description": "", "intent": ""}),
        ]
        with patch.object(lf, "_sample_recent_records", _make_sample(sample)), \
             patch.object(lf, "_current_mentions_for", return_value={"ENC-TSK-B01"}), \
             patch.object(lf, "_emit_drift_iss") as emit:
            result = lf._run_mentions_drift_audit()
        emit.assert_not_called()
        assert result["mismatch_count"] == 0
        assert result["threshold_breached"] is False
        assert result["iss_emitted"] is None

    def test_under_threshold_does_not_emit(self):
        # 1% threshold, 100 records, 1 divergent => exactly at threshold (not >).
        sample = [
            ("task", f"ENC-TSK-S{i:03d}",
             {"title": "see ENC-TSK-B01", "description": "", "intent": ""})
            for i in range(100)
        ]

        # First record diverges, rest match.
        def fake_current(rid, *_a, **_kw):
            return set() if rid == "ENC-TSK-S000" else {"ENC-TSK-B01"}

        with patch.object(lf, "_sample_recent_records", _make_sample(sample)), \
             patch.object(lf, "_current_mentions_for", side_effect=fake_current), \
             patch.object(lf, "_emit_drift_iss") as emit:
            result = lf._run_mentions_drift_audit()
        emit.assert_not_called()
        assert result["mismatch_count"] == 1
        assert result["mismatch_ratio"] == 0.01
        assert result["threshold_breached"] is False

    def test_above_threshold_emits_iss(self):
        # 5 divergent of 100 => 5% ratio > 1% threshold.
        sample = [
            ("task", f"ENC-TSK-S{i:03d}",
             {"title": "see ENC-TSK-B01", "description": "", "intent": ""})
            for i in range(100)
        ]

        def fake_current(rid, *_a, **_kw):
            return set() if rid in {f"ENC-TSK-S{i:03d}" for i in range(5)} else {"ENC-TSK-B01"}

        with patch.object(lf, "_sample_recent_records", _make_sample(sample)), \
             patch.object(lf, "_current_mentions_for", side_effect=fake_current), \
             patch.object(lf, "_emit_drift_iss", return_value="ENC-ISS-EMITTED") as emit:
            result = lf._run_mentions_drift_audit()
        assert emit.called
        assert result["mismatch_count"] == 5
        assert result["threshold_breached"] is True
        assert result["iss_emitted"] == "ENC-ISS-EMITTED"

    def test_skipped_records_do_not_count_as_zero_divergence(self):
        # If graphsearch is down, we must NOT score the record as zero-divergence
        # (which would mask real audit gaps). Skips drop out of the denominator.
        sample = [
            ("task", "ENC-TSK-A01", {"title": "see ENC-TSK-B01", "description": "", "intent": ""}),
            ("task", "ENC-TSK-C01", {"title": "see ENC-TSK-D01", "description": "", "intent": ""}),
        ]

        def fake_current(rid, *_a, **_kw):
            return None if rid == "ENC-TSK-A01" else set()  # C01 diverges

        with patch.object(lf, "_sample_recent_records", _make_sample(sample)), \
             patch.object(lf, "_current_mentions_for", side_effect=fake_current), \
             patch.object(lf, "_emit_drift_iss") as emit:
            result = lf._run_mentions_drift_audit()
        assert result["sample_size"] == 2
        assert result["skipped_transport"] == 1
        assert result["effective_sample"] == 1
        assert result["mismatch_count"] == 1
        assert result["mismatch_ratio"] == 1.0
        assert result["threshold_breached"] is True

    def test_tracker_row_key_is_looked_up_by_bare_id(self):
        # ENC-ISS-886: live rows are keyed "issue#ENC-ISS-886". The lookup and the
        # self-mention check must both use the bare id.
        sample = [("issue", "issue#ENC-ISS-886", {
            "title": "ENC-ISS-886 mentions ENC-TSK-R83", "project_id": "enceladus",
        })]

        def fake_http(_method, url, **_kw):
            assert "record_id=ENC-ISS-886&" in url
            return 200, {"edges": [
                {"start": "ENC-ISS-886", "end": "ENC-TSK-R83", "type": "MENTIONS"}]}

        with patch.object(lf, "_sample_recent_records", _make_sample(sample)), \
             patch.object(lf, "GRAPHSEARCH_URL", "https://api.example/gs"), \
             patch.object(lf, "_http", side_effect=fake_http), \
             patch.object(lf, "_emit_drift_iss") as emit:
            result = lf._run_mentions_drift_audit()
        assert result["mismatch_count"] == 0
        emit.assert_not_called()

    def test_threads_record_project_id_to_current_mentions(self):
        # ENC-TSK-L87: _sample_recent_records draws from the shared tracker
        # table across ALL projects (type-updated-index has no project_id
        # key). A record belonging to a non-"enceladus" project must have
        # its OWN project_id passed to _current_mentions_for, or graphsearch
        # queries the wrong project scope and every such record reads back
        # as a false-positive full mismatch.
        sample = [
            ("task", "DVP-TSK-001", {
                "title": "see ENC-TSK-B01", "description": "", "intent": "",
                "project_id": "devops",
            }),
        ]
        seen_calls = []

        def fake_current(rid, *args, **kwargs):
            project_id = args[0] if args else kwargs.get("project_id")
            seen_calls.append((rid, project_id))
            return {"ENC-TSK-B01"}

        with patch.object(lf, "_sample_recent_records", _make_sample(sample)), \
             patch.object(lf, "_current_mentions_for", side_effect=fake_current), \
             patch.object(lf, "_emit_drift_iss") as emit:
            result = lf._run_mentions_drift_audit()
        assert seen_calls == [("DVP-TSK-001", "devops")]
        assert result["mismatch_count"] == 0
        emit.assert_not_called()

    def test_missing_project_id_falls_back_to_enceladus(self):
        sample = [
            ("task", "ENC-TSK-A01", {"title": "see ENC-TSK-B01", "description": "", "intent": ""}),
        ]
        seen_calls = []

        def fake_current(rid, *args, **kwargs):
            project_id = args[0] if args else kwargs.get("project_id")
            seen_calls.append((rid, project_id))
            return {"ENC-TSK-B01"}

        with patch.object(lf, "_sample_recent_records", _make_sample(sample)), \
             patch.object(lf, "_current_mentions_for", side_effect=fake_current), \
             patch.object(lf, "_emit_drift_iss"):
            lf._run_mentions_drift_audit()
        assert seen_calls == [("ENC-TSK-A01", "enceladus")]

    def test_records_first_10_divergent_in_response(self):
        sample = [
            ("task", f"ENC-TSK-D01{i:02d}",
             {"title": "see ENC-TSK-B01", "description": "", "intent": ""})
            for i in range(15)
        ]
        with patch.object(lf, "_sample_recent_records", _make_sample(sample)), \
             patch.object(lf, "_current_mentions_for", return_value=set()), \
             patch.object(lf, "_emit_drift_iss", return_value="ENC-ISS-X"):
            result = lf._run_mentions_drift_audit()
        assert len(result["divergent_first_10"]) == 10
        assert all("missing" in d for d in result["divergent_first_10"])


# ---------------------------------------------------------------------------
# _sample_recent_records — query-shape correctness for tracker + documents
# ---------------------------------------------------------------------------

class TestSampleRecentRecords:
    def test_uses_correct_indexes_per_table(self):
        """Tracker queries type-updated-index per record_type; documents queries
        project-updated-index. The documents table has no type-updated-index
        GSI — querying it would 400 at runtime."""
        calls: List[Dict[str, Any]] = []

        def fake_query(**kw):
            calls.append({"table": kw["TableName"], "index": kw.get("IndexName")})
            return {"Items": []}

        def fake_get_item(**kw):
            return {}

        ddb_mock = types.SimpleNamespace(query=fake_query, get_item=fake_get_item)
        with patch.object(lf, "_get_ddb", return_value=ddb_mock), \
             patch.object(lf, "TRACKER_TABLE", "trk"), \
             patch.object(lf, "DOCUMENTS_TABLE", "docs"):
            lf._sample_recent_records(per_type_limit=5)

        tracker_calls = [c for c in calls if c["table"] == "trk"]
        doc_calls = [c for c in calls if c["table"] == "docs"]

        # One tracker call per tracker record_type, all using type-updated-index.
        assert len(tracker_calls) == len(lf._TRACKER_RECORD_TYPES)
        assert all(c["index"] == "type-updated-index" for c in tracker_calls)

        # Exactly one documents call, using project-updated-index.
        assert len(doc_calls) == 1
        assert doc_calls[0]["index"] == "project-updated-index"

    def test_documents_skip_followup_get_item(self):
        """The documents project-updated-index has Projection=ALL, so the
        sample should consume the row directly without a second GetItem call."""
        get_item_calls: List[Dict[str, Any]] = []

        def fake_query(**kw):
            if kw["TableName"] == "docs":
                return {"Items": [{
                    "document_id": {"S": "DOC-ABCDEF012345"},
                    "project_id":  {"S": "enceladus"},
                    "record_type": {"S": "document"},
                    "title":       {"S": "Test doc"},
                    "description": {"S": "see ENC-TSK-G43"},
                    "content":     {"S": ""},
                }]}
            return {"Items": []}

        def fake_get_item(**kw):
            get_item_calls.append({"table": kw["TableName"], "key": kw.get("Key")})
            return {}

        ddb_mock = types.SimpleNamespace(query=fake_query, get_item=fake_get_item)
        with patch.object(lf, "_get_ddb", return_value=ddb_mock), \
             patch.object(lf, "TRACKER_TABLE", "trk"), \
             patch.object(lf, "DOCUMENTS_TABLE", "docs"):
            sample = lf._sample_recent_records(per_type_limit=5)

        # Tracker GetItems may happen (none in this stub since Items: []).
        # Documents GetItems must NOT happen.
        assert all(c["table"] != "docs" for c in get_item_calls)
        # The document row must be returned with the document_id as the second tuple element.
        doc_records = [s for s in sample if s[0] == "document"]
        assert len(doc_records) == 1
        assert doc_records[0][1] == "DOC-ABCDEF012345"
        assert doc_records[0][2]["title"] == "Test doc"


# ---------------------------------------------------------------------------
# Dispatch — daily_drift_audit chains mentions_drift_audit
# ---------------------------------------------------------------------------

class TestDispatch:
    def test_daily_drift_audit_chains_mentions(self):
        with patch.object(lf, "_run_daily_drift_audit",
                          return_value={"action": "daily_drift_audit", "total_anomalies": 0}), \
             patch.object(lf, "_run_mentions_drift_audit",
                          return_value={"action": "mentions_drift_audit", "mismatch_count": 0}):
            resp = lf.lambda_handler({"action": "daily_drift_audit"}, None)
        assert resp["statusCode"] == 200
        import json
        body = json.loads(resp["body"])
        assert body["action"] == "daily_drift_audit"
        assert body["mentions_audit"]["action"] == "mentions_drift_audit"

    def test_daily_drift_audit_continues_when_mentions_audit_raises(self):
        with patch.object(lf, "_run_daily_drift_audit",
                          return_value={"action": "daily_drift_audit", "total_anomalies": 0}), \
             patch.object(lf, "_run_mentions_drift_audit",
                          side_effect=RuntimeError("graphsearch down")):
            resp = lf.lambda_handler({"action": "daily_drift_audit"}, None)
        import json
        body = json.loads(resp["body"])
        assert body["mentions_audit"]["status"] == "error"
        assert "graphsearch down" in body["mentions_audit"]["error"]

    def test_mentions_drift_audit_direct_dispatch(self):
        with patch.object(lf, "_run_mentions_drift_audit",
                          return_value={"action": "mentions_drift_audit", "mismatch_count": 0}):
            resp = lf.lambda_handler({"action": "mentions_drift_audit"}, None)
        assert resp["statusCode"] == 200
        import json
        assert json.loads(resp["body"])["action"] == "mentions_drift_audit"


class TestEmitViaAnomalyResponder:
    """ENC-TSK-R83-0B: breach is handed to the anomaly-responder, never the legacy ENC-ISS POST."""

    class _Payload:
        def __init__(self, data): self._d = data
        def read(self): import json; return json.dumps(self._d).encode()

    class _Lambda:
        def __init__(self, payload, error=None):
            self.calls, self._payload, self._error = [], payload, error
        def invoke(self, **kw):
            self.calls.append(kw)
            r = {"Payload": TestEmitViaAnomalyResponder._Payload(self._payload)}
            if self._error: r["FunctionError"] = "Unhandled"
            return r

    DIV = [{"record_id": "ENC-TSK-1", "record_type": "task", "missing": {"ENC-TSK-2"}, "extra": set()}]

    def test_invokes_with_mentions_drift_source_and_returns_issue_id(self):
        import json
        fake = self._Lambda({"results": [{"action": "replayed", "issue_id": "ENC-ISS-9"}]})
        with patch.object(lf, "ANOMALY_RESPONDER_FUNCTION", "responder-fn"), \
             patch.object(lf, "_get_lambda", return_value=fake):
            out = lf._emit_drift_via_responder("2026-11-02T10:00:00Z", 96, 33, self.DIV, True)
        assert out == "ENC-ISS-9"
        call = fake.calls[0]
        assert call["FunctionName"] == "responder-fn" and call["InvocationType"] == "RequestResponse"
        sns = json.loads(call["Payload"])["Records"][0]["Sns"]
        assert sns["MessageAttributes"]["anomaly_source"]["Value"] == "mentions-drift"
        msg = json.loads(sns["Message"])
        assert msg["threshold_breached"] is True and msg["has_missing"] is True and msg["has_extra"] is False

    def test_function_error_returns_none_without_legacy_fallback(self):
        fake = self._Lambda({"errorMessage": "boom"}, error=True)
        with patch.object(lf, "ANOMALY_RESPONDER_FUNCTION", "responder-fn"), \
             patch.object(lf, "_get_lambda", return_value=fake), \
             patch.object(lf, "_emit_drift_iss") as legacy:
            assert lf._emit_drift_via_responder("t", 10, 5, self.DIV, True) is None
        legacy.assert_not_called()
