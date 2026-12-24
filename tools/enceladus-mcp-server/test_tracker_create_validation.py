import asyncio
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import io
import json
import pathlib
import sys
import threading
import urllib.error
import urllib.parse
from unittest.mock import patch

from pydantic import AnyUrl, TypeAdapter


MODULE_PATH = pathlib.Path(__file__).with_name("server.py")
SPEC = importlib.util.spec_from_file_location("enceladus_server_unit", MODULE_PATH)
server = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
sys.modules[SPEC.name] = server
SPEC.loader.exec_module(server)


def _run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


def _call_tracker_create(args: dict) -> dict:
    content = _run(server._tracker_create(args))
    assert content, "tracker_create returned empty content"
    return json.loads(content[0].text)


class _FakeDdb:
    def __init__(self):
        self.put_requests = []
        self.counters = {}

    def get_item(self, TableName, Key, **_kwargs):  # noqa: N803
        if TableName == server.PROJECTS_TABLE:
            return {
                "Item": {
                    "project_id": {"S": "devops"},
                    "prefix": {"S": "DVP"},
                }
            }
        return {}

    def query(self, **_kwargs):
        return {"Items": []}

    def update_item(self, **kwargs):
        key = kwargs["Key"]
        item_key = (key["project_id"]["S"], key["record_id"]["S"])
        seed = int(kwargs["ExpressionAttributeValues"][":seed"]["N"])
        current = self.counters.get(item_key, seed)
        next_num = current + 1
        self.counters[item_key] = next_num
        return {"Attributes": {"next_num": {"N": str(next_num)}}}

    def put_item(self, **kwargs):
        self.put_requests.append(kwargs)


class _ConcurrentIdFakeDdb:
    def __init__(self, existing_max: int = 500):
        self.lock = threading.Lock()
        self.items = {}
        self.put_requests = []
        for num in range(1, existing_max + 1):
            rid = f"DVP-TSK-{num:03d}"
            key = ("devops", f"task#{rid}")
            self.items[key] = {
                "project_id": {"S": "devops"},
                "record_id": {"S": f"task#{rid}"},
                "item_id": {"S": rid},
                "record_type": {"S": "task"},
            }

    def get_item(self, TableName, Key, **_kwargs):  # noqa: N803
        if TableName == server.PROJECTS_TABLE:
            return {
                "Item": {
                    "project_id": {"S": "devops"},
                    "prefix": {"S": "DVP"},
                }
            }
        if TableName == server.TRACKER_TABLE:
            key = (Key["project_id"]["S"], Key["record_id"]["S"])
            with self.lock:
                item = self.items.get(key)
            return {"Item": dict(item)} if item else {}
        return {}

    def query(self, **kwargs):
        pid = kwargs["ExpressionAttributeValues"][":pid"]["S"]
        record_prefix = kwargs["ExpressionAttributeValues"][":rtype_prefix"]["S"]
        with self.lock:
            rows = [
                {"record_id": {"S": record_id}}
                for (project_id, record_id), _item in self.items.items()
                if project_id == pid and record_id.startswith(record_prefix)
            ]
        return {"Items": rows}

    def update_item(self, **kwargs):
        key = kwargs["Key"]
        item_key = (key["project_id"]["S"], key["record_id"]["S"])
        seed = int(kwargs["ExpressionAttributeValues"][":seed"]["N"])
        with self.lock:
            existing = dict(self.items.get(item_key, {}))
            current = int(existing.get("next_num", {"N": str(seed)})["N"])
            next_num = current + 1
            existing["project_id"] = {"S": item_key[0]}
            existing["record_id"] = {"S": item_key[1]}
            existing["next_num"] = {"N": str(next_num)}
            self.items[item_key] = existing
        return {"Attributes": {"next_num": {"N": str(next_num)}}}

    def put_item(self, **kwargs):
        item = kwargs["Item"]
        key = (item["project_id"]["S"], item["record_id"]["S"])
        with self.lock:
            if kwargs.get("ConditionExpression") == "attribute_not_exists(record_id)" and key in self.items:
                raise server.ClientError(
                    {"Error": {"Code": "ConditionalCheckFailedException", "Message": "collision"}},
                    "PutItem",
                )
            self.items[key] = dict(item)
            self.put_requests.append(kwargs)


def test_tracker_create_task_rejects_missing_acceptance_criteria():
    gov_hash = server._compute_governance_hash()
    with patch.object(server, "_get_ddb") as mock_get_ddb:
        result = _call_tracker_create(
            {
                "project_id": "devops",
                "record_type": "task",
                "title": "Task missing criteria",
                "governance_hash": gov_hash,
            }
        )

    assert "error" in result
    assert "acceptance_criteria" in result["error"]
    mock_get_ddb.assert_not_called()


def test_tracker_create_task_stores_acceptance_criteria():
    gov_hash = server._compute_governance_hash()
    fake_ddb = _FakeDdb()
    with patch.object(server, "_get_ddb", return_value=fake_ddb):
        result = _call_tracker_create(
            {
                "project_id": "devops",
                "record_type": "task",
                "title": "Task with criteria",
                "governance_hash": gov_hash,
                "acceptance_criteria": ["  first criterion  ", "", "second criterion"],
            }
        )

    assert result.get("success") is True
    assert fake_ddb.put_requests
    item = fake_ddb.put_requests[0]["Item"]
    assert "acceptance_criteria" in item
    criteria = [entry["S"] for entry in item["acceptance_criteria"]["L"]]
    assert criteria == ["first criterion", "second criterion"]


def test_tracker_create_rejects_coordination_without_request_id():
    gov_hash = server._compute_governance_hash()
    with patch.object(server, "_get_ddb") as mock_get_ddb:
        result = _call_tracker_create(
            {
                "project_id": "devops",
                "record_type": "task",
                "title": "Coordination task missing request id",
                "governance_hash": gov_hash,
                "acceptance_criteria": ["first criterion"],
                "coordination": True,
            }
        )

    assert "error" in result
    assert "coordination=true requires coordination_request_id" in result["error"]
    mock_get_ddb.assert_not_called()


def test_tracker_create_dispatch_sets_coordination_fields():
    gov_hash = server._compute_governance_hash()
    fake_ddb = _FakeDdb()
    with patch.object(server, "_get_ddb", return_value=fake_ddb):
        result = _call_tracker_create(
            {
                "project_id": "devops",
                "record_type": "task",
                "title": "Dispatch-created task",
                "governance_hash": gov_hash,
                "acceptance_criteria": ["first criterion"],
                "dispatch_id": "DSP-ABC123",
                "coordination": False,
            }
        )

    assert result.get("success") is True
    item = fake_ddb.put_requests[0]["Item"]
    assert item["coordination"] == {"BOOL": True}
    assert item["coordination_request_id"] == {"S": "DSP-ABC123"}


def test_tracker_create_concurrent_ids_are_unique_for_100_plus_requests():
    gov_hash = server._compute_governance_hash()
    fake_ddb = _ConcurrentIdFakeDdb(existing_max=500)

    def _create(idx: int) -> str:
        result = _call_tracker_create(
            {
                "project_id": "devops",
                "record_type": "task",
                "title": f"Concurrent task {idx}",
                "governance_hash": gov_hash,
                "acceptance_criteria": [f"criterion {idx}"],
            }
        )
        assert result.get("success") is True, result
        return result["record_id"]

    with patch.object(server, "_get_ddb", return_value=fake_ddb):
        with ThreadPoolExecutor(max_workers=24) as pool:
            ids = list(pool.map(_create, range(120)))

    assert len(ids) == 120
    assert len(set(ids)) == 120
    numeric = sorted(int(record_id.split("-")[2]) for record_id in ids)
    assert numeric[0] == 501
    assert numeric[-1] == 620


class _FakeS3:
    def __init__(self, payload: str):
        self.payload = payload.encode("utf-8")
        self.calls = []

    def get_object(self, **kwargs):
        self.calls.append(kwargs)
        return {"Body": io.BytesIO(self.payload)}


def test_read_resource_governance_accepts_anyurl_object():
    fake_s3 = _FakeS3("# agents governance")
    governance_uri = TypeAdapter(AnyUrl).validate_python("governance://agents.md")
    with patch.object(
        server,
        "_governance_catalog",
        return_value={
            "governance://agents.md": {
                "s3_bucket": "jreese-net",
                "s3_key": "governance/live/agents.md",
            }
        },
    ), patch.object(server, "_get_s3", return_value=fake_s3):
        content = _run(server.read_resource(governance_uri))

    assert content == "# agents governance"
    assert fake_s3.calls
    assert fake_s3.calls[0]["Key"] == "governance/live/agents.md"


def test_read_resource_governance_agents_direct_s3_path_without_catalog_lookup():
    fake_s3 = _FakeS3("# agents direct")
    governance_uri = TypeAdapter(AnyUrl).validate_python("governance://agents.md")
    with patch.object(server, "_governance_catalog", return_value={}), patch.object(
        server, "_get_s3", return_value=fake_s3
    ):
        content = _run(server.read_resource(governance_uri))

    assert content == "# agents direct"
    assert fake_s3.calls
    assert fake_s3.calls[0]["Key"] == "governance/live/agents.md"


def test_read_resource_governance_agents_returns_fetch_error_when_direct_path_fails():
    class _FailingS3:
        def get_object(self, **_kwargs):
            raise RuntimeError("NoSuchKey")

    with patch.object(server, "_governance_catalog", return_value={}), patch.object(
        server, "_get_s3", return_value=_FailingS3()
    ):
        content = _run(server.read_resource("governance://agents.md"))

    assert content.startswith("# Failed to fetch governance resource governance://agents.md")
    assert "NoSuchKey" in content


def test_list_resources_includes_agents_when_catalog_empty():
    with patch.object(server, "_governance_catalog", return_value={}):
        resources = _run(server.list_resources())

    uris = [str(r.uri) for r in resources]
    assert "governance://agents.md" in uris


def test_read_resource_project_reference_accepts_anyurl_object():
    fake_s3 = _FakeS3("# project reference")
    ref_uri = TypeAdapter(AnyUrl).validate_python("projects://reference/enceladus")
    with patch.object(server, "_get_s3", return_value=fake_s3):
        content = _run(server.read_resource(ref_uri))

    assert content == "# project reference"
    assert fake_s3.calls
    assert fake_s3.calls[0]["Key"] == f"{server.S3_REFERENCE_PREFIX}/enceladus.md"


def test_require_governance_hash_accepts_fresh_local_when_api_hash_is_stale():
    stale_api_hash = "a" * 64
    fresh_hash = "b" * 64
    with patch.object(server, "_get_governance_hash_via_api", return_value=stale_api_hash), patch.object(
        server, "_compute_governance_hash", return_value=fresh_hash
    ):
        err = server._require_governance_hash({"governance_hash": fresh_hash})

    assert err is None


class _PolicyDdb:
    def __init__(self):
        self.put_calls = []

    def get_item(self, TableName, Key, **_kwargs):  # noqa: N803
        if TableName == server.GOVERNANCE_POLICIES_TABLE:
            return {
                "Item": {
                    "policy_id": {"S": server.DOCUMENT_STORAGE_POLICY_ID},
                    "status": {"S": "active"},
                    "enforcement_mode": {"S": "enforce"},
                    "allowed_targets": {"L": [{"S": "docstore_api"}, {"S": "governance_s3"}]},
                }
            }
        return {}

    def put_item(self, **kwargs):
        self.put_calls.append(kwargs)


def test_document_policy_denies_local_paths_for_documents_put():
    fake_ddb = _PolicyDdb()
    with patch.object(server, "_get_ddb", return_value=fake_ddb):
        denial = server._enforce_document_storage_policy(
            operation="documents_put",
            storage_target="docstore_api",
            args={"file_name": "/tmp/illegal.md", "project_id": "enceladus"},
        )

    assert denial is not None
    assert denial["error"]["code"] == "POLICY_DENIED"
    assert fake_ddb.put_calls
    assert fake_ddb.put_calls[0]["TableName"] == server.AGENT_COMPLIANCE_TABLE


def test_document_policy_allows_docstore_basename_file():
    fake_ddb = _PolicyDdb()
    with patch.object(server, "_get_ddb", return_value=fake_ddb):
        denial = server._enforce_document_storage_policy(
            operation="documents_put",
            storage_target="docstore_api",
            args={"file_name": "summary.md", "project_id": "enceladus"},
        )

    assert denial is None
    assert fake_ddb.put_calls


# ENC-TSK-S44 / ENC-ISS-894: governance_update is an HTTP PUT to the governance API (archival and the S3 write happen
# server-side in the coordination Lambda). These tests exercise it ONLY through a recording fake of the urlopen
# transport, so no request can reach a host: the old versions sent "# content" through the live transport and rotated
# the production governance bundle on every run.
GOVERNANCE_BASE_FOR_SHAPE = "https://enceladus.jreese.net/api/v1/governance"


class _FakeGovernanceTransport:
    """Recording stand-in for urllib.request.urlopen: returns a queued JSON body or raises a queued HTTPError."""

    def __init__(self, response=None, http_error=None):
        self.requests = []
        self.response = response if response is not None else {"success": True}
        self.http_error = http_error

    def __call__(self, req, *args, **kwargs):
        self.requests.append(req)
        if self.http_error is not None:
            code, body = self.http_error
            raise urllib.error.HTTPError(req.full_url, code, "error", {}, io.BytesIO(json.dumps(body).encode("utf-8")))
        return _FakeHttpResponse(json.dumps(self.response).encode("utf-8"))


class _FakeHttpResponse:
    def __init__(self, body: bytes):
        self._body = body

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False


def _call_governance_update(args: dict, transport: _FakeGovernanceTransport) -> dict:
    # The conftest guard points GOVERNANCE_API_BASE at an inert host; pin the production route shape purely as a string
    # to assert on, while the transport stays the recording fake.
    with patch.object(server, "_require_governance_hash_envelope", return_value=None), patch.object(
        server, "_enforce_document_storage_policy", return_value=None
    ), patch.object(server, "GOVERNANCE_API_BASE", GOVERNANCE_BASE_FOR_SHAPE), patch.object(
        server, "GOVERNANCE_API_INTERNAL_API_KEY", "test-internal-key"
    ), patch.object(server, "_cache_governance_hash"), patch.object(
        server.urllib.request, "urlopen", transport
    ):
        content = _run(server._governance_update(args))
    assert content, "governance_update returned empty content"
    return json.loads(content[0].text)


def _assert_put_shape(req, *, file_name: str, content: str, change_summary: str, governance_hash: str):
    assert req.get_method() == "PUT"
    assert req.full_url == f"{GOVERNANCE_BASE_FOR_SHAPE}/{file_name}"
    assert urllib.parse.urlparse(req.full_url).path == f"/api/v1/governance/{file_name}"
    assert req.get_header("Content-type") == "application/json"
    assert req.get_header("X-coordination-internal-key") == "test-internal-key"
    assert json.loads(req.data.decode("utf-8")) == {
        "file_name": file_name,
        "content": content,
        "change_summary": change_summary,
        "governance_hash": governance_hash,
    }


def test_governance_update_aborts_when_archive_write_fails():
    transport = _FakeGovernanceTransport(
        http_error=(
            502,
            {
                "success": False,
                "error": {
                    "code": "UPSTREAM_ERROR",
                    "message": "governance archive write failed; live object not modified",
                    "retryable": True,
                    "details": {},
                },
            },
        )
    )
    result = _call_governance_update(
        {
            "governance_hash": "a" * 64,
            "file_name": "agents.md",
            "content": "# new",
            "change_summary": "test update",
        },
        transport,
    )

    assert result.get("success") is False
    assert result["error"]["code"] == "UPSTREAM_ERROR"
    assert "archive" in result["error"]["message"].lower()
    assert len(transport.requests) == 1
    _assert_put_shape(
        transport.requests[0], file_name="agents.md", content="# new", change_summary="test update", governance_hash="a" * 64
    )


def test_governance_update_allows_first_write_without_existing_object():
    transport = _FakeGovernanceTransport(
        response={
            "success": True,
            "status": "updated",
            "s3_key": "governance/live/agents.md",
            "governance_hash": "b" * 64,
        }
    )
    result = _call_governance_update(
        {
            "governance_hash": "b" * 64,
            "file_name": "agents.md",
            "content": "# first",
            "change_summary": "first publish",
        },
        transport,
    )

    assert result["status"] == "updated"
    assert result["s3_key"] == "governance/live/agents.md"
    assert "archived_to" not in result
    assert len(transport.requests) == 1
    _assert_put_shape(
        transport.requests[0], file_name="agents.md", content="# first", change_summary="first publish", governance_hash="b" * 64
    )


def test_governance_update_blocks_on_existing_read_failure():
    transport = _FakeGovernanceTransport(
        http_error=(
            502,
            {
                "success": False,
                "error": {
                    "code": "UPSTREAM_ERROR",
                    "message": "could not read existing object; write blocked for archival safety",
                    "retryable": True,
                    "details": {},
                },
            },
        )
    )
    result = _call_governance_update(
        {
            "governance_hash": "c" * 64,
            "file_name": "agents.md",
            "content": "# content",
            "change_summary": "update",
        },
        transport,
    )

    assert result.get("success") is False
    assert result["error"]["code"] == "UPSTREAM_ERROR"
    assert "archival safety" in result["error"]["message"]
    assert len(transport.requests) == 1  # no retry / second write after the upstream refusal
    _assert_put_shape(
        transport.requests[0], file_name="agents.md", content="# content", change_summary="update", governance_hash="c" * 64
    )


def test_governance_update_forwards_if_match_and_passes_a_stale_refusal_back():
    """ENC-ISS-976: the base the writer named reaches the API, and its refusal reaches the writer."""
    live = "e" * 64
    transport = _FakeGovernanceTransport(
        http_error=(
            412,
            {
                "success": False,
                "error": "agents.md changed after the version you edited. Nothing was written.",
                "error_envelope": {
                    "code": "PRECONDITION_FAILED",
                    "message": "agents.md changed after the version you edited. Nothing was written.",
                    "retryable": False,
                    "details": {"live_content_hash": live},
                },
            },
        )
    )
    result = _call_governance_update(
        {
            "governance_hash": "a" * 64,
            "file_name": "agents.md",
            "content": "# new",
            "change_summary": "test update",
            "if_match": "f" * 64,
        },
        transport,
    )

    assert json.loads(transport.requests[0].data.decode("utf-8"))["if_match"] == "f" * 64
    assert result.get("success") is False
    assert "PRECONDITION_FAILED" in json.dumps(result)
    assert live in json.dumps(result)


def test_governance_update_never_reaches_a_host_without_a_test_transport():
    """Guard regression (ENC-ISS-894): with no test transport installed the hermetic conftest blocks the call."""
    with patch.object(server, "_require_governance_hash_envelope", return_value=None), patch.object(
        server, "_enforce_document_storage_policy", return_value=None
    ):
        content = _run(
            server._governance_update(
                {"governance_hash": "d" * 64, "file_name": "agents.md", "content": "# content", "change_summary": "x"}
            )
        )
    result = json.loads(content[0].text)
    assert result.get("success") is False
    assert "hermetic test: network call blocked" in result["error"]["message"]
    assert server.GOVERNANCE_API_BASE == "http://127.0.0.1:9"
    assert not server.GOVERNANCE_API_INTERNAL_API_KEY


# ---------------------------------------------------------------------------
# ENC-TSK-C26 / ENC-ISS-175 — transition_type forwarding regression tests
#
# These tests pin the contract that _tracker_create() forwards transition_type
# through to the tracker_mutation Lambda HTTP payload. Prior to the fix the
# field was silently dropped from the allowlist, leaving no_code/code_only
# tasks permanently bricked into the default github_pr_deploy arc.
# ---------------------------------------------------------------------------


def _capture_tracker_payload(result_payload):
    """Build a (capture_list, side_effect) pair for patching _tracker_api_request.

    Captures every (method, path, payload) tuple the MCP server hands to the
    HTTP request helper. The patched function returns ``result_payload`` so the
    upstream call appears successful.
    """
    captured = []

    def _fake(method, path="", payload=None, query=None):
        captured.append({"method": method, "path": path, "payload": payload, "query": query})
        return result_payload

    return captured, _fake


def test_tracker_create_forwards_transition_type_no_code():
    """transition_type=no_code must reach the tracker_mutation Lambda payload."""
    captured, fake_request = _capture_tracker_payload(
        {"success": True, "record_id": "ENC-TSK-TEST"}
    )
    with patch.object(server, "_require_governance_hash", return_value=None), \
         patch.object(server, "_tracker_api_request", side_effect=fake_request):
        result = _call_tracker_create(
            {
                "project_id": "enceladus",
                "record_type": "task",
                "title": "no_code repro task",
                "governance_hash": "test-hash",
                "acceptance_criteria": ["verify forwarding"],
                "transition_type": "no_code",
            }
        )

    assert result.get("success") is True
    assert len(captured) == 1
    payload = captured[0]["payload"]
    assert payload is not None
    assert payload.get("transition_type") == "no_code", (
        f"transition_type was dropped from MCP payload: {payload!r}"
    )


def test_tracker_create_forwards_transition_type_code_only():
    captured, fake_request = _capture_tracker_payload(
        {"success": True, "record_id": "ENC-TSK-TEST"}
    )
    with patch.object(server, "_require_governance_hash", return_value=None), \
         patch.object(server, "_tracker_api_request", side_effect=fake_request):
        _call_tracker_create(
            {
                "project_id": "enceladus",
                "record_type": "task",
                "title": "code_only repro task",
                "governance_hash": "test-hash",
                "acceptance_criteria": ["verify forwarding"],
                "transition_type": "code_only",
            }
        )

    assert captured[0]["payload"].get("transition_type") == "code_only"


def test_tracker_create_omits_transition_type_when_not_provided():
    """When the caller does not pass transition_type, it must not appear in the payload."""
    captured, fake_request = _capture_tracker_payload(
        {"success": True, "record_id": "ENC-TSK-TEST"}
    )
    with patch.object(server, "_require_governance_hash", return_value=None), \
         patch.object(server, "_tracker_api_request", side_effect=fake_request):
        _call_tracker_create(
            {
                "project_id": "enceladus",
                "record_type": "task",
                "title": "default-arc task",
                "governance_hash": "test-hash",
                "acceptance_criteria": ["verify"],
            }
        )

    assert "transition_type" not in captured[0]["payload"]
