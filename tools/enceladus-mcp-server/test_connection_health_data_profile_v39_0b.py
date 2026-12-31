"""ENC-TSK-V39-0B: connection_health names what the gamma plane holds.

The gamma answer carries a ``data_profile`` block so a session learns it in its
first call. The production answer is unchanged: it gets no such block.
"""
import json
from unittest.mock import patch

from test_code_mode import _load_server, _run


def _health(monkeypatch, **env):
    for name in ("ENVIRONMENT_SUFFIX", "ENV_SUFFIX", "AWS_LAMBDA_FUNCTION_NAME"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    server = _load_server(ENCELADUS_MCP_INTERFACE_MODE="code")
    with patch.object(server, "_health_api_request", return_value={"dynamodb": "ok", "s3": "ok"}), \
            patch.object(server, "_graph_health_check", return_value={"status": "ok"}), \
            patch.object(server, "_code_capabilities", return_value={}), \
            patch.object(server, "_get_cost_digest", return_value={"status": "unavailable"}):
        return json.loads(_run(server._connection_health({}))[0].text)


def test_gamma_answer_carries_the_data_profile(monkeypatch):
    profile = _health(monkeypatch, ENVIRONMENT_SUFFIX="-gamma")["data_profile"]

    assert profile["plane"] == "gamma"
    assert profile["seed_date"] == "2026-06-23"
    assert profile["baseline_version"] == "seed-2026-06-23"
    assert profile["baseline_built"] is False
    assert profile["brief_document_id"] == "DOC-02E97CA634C6"
    assert profile["brief_version"] == "1.0"
    assert profile["contract_document_id"] == "DOC-B5453EF7F96F"
    assert profile["record_counts"] == {
        "measured_at": "2026-12-30",
        "tracker_records": 6325,
        "documents": 1396,
        "graph_nodes": 7948,
        "graph_relationships": 21149,
    }
    assert "production" in profile["read_by_id"]


def test_gamma_is_recognised_by_function_name(monkeypatch):
    answer = _health(monkeypatch, AWS_LAMBDA_FUNCTION_NAME="some-function-gamma")

    assert answer["data_profile"]["plane"] == "gamma"


def test_production_answer_has_no_data_profile(monkeypatch):
    answer = _health(monkeypatch, AWS_LAMBDA_FUNCTION_NAME="some-function")

    assert "data_profile" not in answer


def test_caller_cannot_change_the_declared_profile(monkeypatch):
    first = _health(monkeypatch, ENVIRONMENT_SUFFIX="gamma")
    server = _load_server(ENCELADUS_MCP_INTERFACE_MODE="code")
    server._gamma_data_profile()["record_counts"]["documents"] = 0

    assert server._gamma_data_profile()["record_counts"]["documents"] == 1396
    assert first["data_profile"]["record_counts"]["documents"] == 1396
