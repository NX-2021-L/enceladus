"""ENC-TSK-U27-0B (ENC-PLN-116 stage S3; contract DOC-BAB9E188BDBD sections 6, 7, 8 and 10).

The tracker's side of the component scope verdict: components at create and set (AT-3, AT-10
and AT-12 of BRD DOC-1CF837073748 section 12), the four fields only the checkout service
writes, and the refusal of tracker.set while a task is latched.

No AWS: every table is the in-memory FakeDDB below.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

os.environ.setdefault("AWS_DEFAULT_REGION", "us-west-2")
os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
_spec = importlib.util.spec_from_file_location(
    "tracker_mutation_component_scope_u27", os.path.join(_HERE, "lambda_function.py")
)
tm = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = tm
_spec.loader.exec_module(tm)

import component_scope as scope  # noqa: E402

REPO = "Acme/App"
TASK = "ENC-TSK-001"
MCP_UA = "enceladus-mcp-server/1.2.0"
INTERNAL = {"auth_mode": "internal-key"}
HUMAN = {"auth_mode": "cognito", "token_use": "id", "cognito:username": "io", "sub": "sub-io",
         "email": "io@example.com"}
#: The sign-in that coordination_api hands to a caller with the shared key: a real ID token, but no person.
AGENT_USER = {"token_use": "id", "cognito:username": "agent", "sub": "sub-agent", "email": "agent@Enceladus.Internal"}


def typed(row):
    return {name: tm._ser_value(value) for name, value in row.items()}


class FakeDDB:
    def __init__(self):
        self.components, self.records, self.trains = {}, {}, {}
        self.updates, self.puts, self.reads = [], [], []
        self.fail = set()

    def _call(self, name, table):
        self.reads.append((name, table))
        if name in self.fail:
            raise RuntimeError(f"{name} failed")

    def component(self, cid, project="enceladus", **over):
        row = {"component_id": cid, "project_id": project, "status": "active",
               "lifecycle_status": "production", "required_transition_type": "code",
               "component_class": "physical"}
        row.update(over)
        self.components[cid] = typed(row)

    def mode(self, repo, mode, **over):
        key = scope.mode_key(repo)
        self.components[key] = typed({"component_id": key, "record_kind": "scope_mode",
                                      "repo": repo, "mode": mode, "stage": "A", "version": 1, **over})

    def task(self, record_id=TASK, **over):
        row = {"project_id": "enceladus", "record_id": f"task#{record_id}", "item_id": record_id,
               "status": "in-progress", "record_type": "task", "sync_version": 1, "history": []}
        row.update(over)
        self.records[("enceladus", row["record_id"])] = typed(row)

    def get_item(self, TableName, Key, **_):
        if TableName == tm.COMPONENTS_TABLE:
            self._call("get_item", TableName)
            item = self.components.get(Key["component_id"]["S"])
        elif TableName == tm.CHECKOUT_TOKENS_TABLE:
            self._call("train", TableName)
            item = self.trains.get(Key["pk"]["S"])
        else:
            item = self.records.get((Key["project_id"]["S"], Key["record_id"]["S"]))
        return {"Item": item} if item else {}

    def batch_get_item(self, RequestItems):
        (table, request), = RequestItems.items()
        self._call("batch_get_item", table)
        keys = [k["component_id"]["S"] for k in request["Keys"]]
        assert len(keys) == len(set(keys)), "BatchGetItem refuses a repeated key"
        return {"Responses": {table: [self.components[k] for k in keys if k in self.components]},
                "UnprocessedKeys": {}}

    def update_item(self, **kwargs):
        self.updates.append(kwargs)
        return {}

    def put_item(self, **kwargs):
        self.puts.append(kwargs)
        return {}

    def stored_value(self):
        return tm._deser_val(self.updates[-1]["ExpressionAttributeValues"][":val"])


def event(user_agent=None, key_header=None, headers=None, top=None, **parts):
    headers = dict(headers or {})
    if user_agent:
        headers["user-agent"] = user_agent
    if key_header:
        headers["x-checkout-service-key"] = key_header
    http = {"userAgent": user_agent or ""}
    return {"headers": headers, "requestContext": {"http": http}, **parts, **(top or {})}


MARKER = {"enceladus_internal_caller": "checkout_service"}
MCP = event(MCP_UA)
#: A holder of the shared internal key over HTTP, the checkout service's own HTTP path included.
SHARED_KEY_HTTP = event("Python-urllib/3.12", headers={"x-coordination-internal-key": "shared"})
#: The checkout service's direct invoke of the tracker.
DIRECT = event("enceladus-checkout-service", headers={"x-coordination-internal-key": "shared"}, top=MARKER)
#: The two other functions that may invoke the tracker directly, in the exact shapes they send
#: (server.py _build_tool_event, coordination_api _invoke_tracker_mutation_api). Both carry agent input
#: in body, query or headers only, so a marker an agent sends through them never reaches the top level.
CONNECTOR_DIRECT = {
    "version": "2.0", "routeKey": "$default", "rawPath": "/api/v1/tracker/enceladus/task/ENC-TSK-1",
    "rawQueryString": "enceladus_internal_caller=checkout_service",
    "queryStringParameters": {"enceladus_internal_caller": ["checkout_service"]},
    "headers": {"x-coordination-internal-key": "shared", "user-agent": MCP_UA, **MARKER},
    "requestContext": {"http": {"method": "PATCH", "path": "/api/v1/tracker/enceladus/task/ENC-TSK-1",
                                "protocol": "HTTP/1.1", "sourceIp": "127.0.0.1", "userAgent": MCP_UA},
                       "routeKey": "$default", "stage": "$default", "requestId": "r"},
    "isBase64Encoded": False, "body": json.dumps(MARKER),
}
COORDINATION_DIRECT = {
    "version": "2.0", "routeKey": "PATCH /api/v1/tracker/enceladus/task/ENC-TSK-1",
    "rawPath": "/api/v1/tracker/enceladus/task/ENC-TSK-1", "httpMethod": "PATCH",
    "requestContext": {"http": {"method": "PATCH", "path": "/api/v1/tracker/enceladus/task/ENC-TSK-1"}},
    "headers": {"Accept": "application/json", "X-Coordination-Internal-Key": "shared"},
    "isBase64Encoded": False, "body": json.dumps(MARKER),
}
#: The marker anywhere an HTTP caller can put it, a top-level key with another value, and the direct
#: invokes that do not come from the checkout service.
FORGED = (
    CONNECTOR_DIRECT,
    COORDINATION_DIRECT,
    event(headers=MARKER),
    event(body=json.dumps(MARKER)),
    event(queryStringParameters=MARKER),
    {"headers": {}, "requestContext": {"http": {}, **MARKER}},
    event(top={"enceladus_internal_caller": "someone_else"}),
    event(top={"enceladus_internal_caller": True}),
)


def body_of(response):
    return json.loads(response["body"])


def code_of(response):
    body = body_of(response)
    return body.get("code") or (body.get("error_envelope") or {}).get("code")


class Base(unittest.TestCase):
    def setUp(self):
        self.ddb = FakeDDB()
        self.ddb.component("comp-api")
        self.ddb.component("comp-web")
        self.ddb.component("comp-docs", required_transition_type="documentation")
        self.ddb.component("comp-devops-docs", project="devops", required_transition_type="documentation")
        self.ddb.component("comp-devops-code", project="devops")
        self.ddb.component("comp-gone", status="archived", lifecycle_status="archived")
        self.ddb.component("comp-no", lifecycle_status="rejected")
        self.ddb.component("comp-idea", lifecycle_status="proposed")
        self.ddb.component("comp-old", lifecycle_status="deprecated")
        self.ddb.component("proposal-1", record_kind="proposal")
        for patcher in (
            mock.patch.object(tm, "_get_ddb", return_value=self.ddb),
            mock.patch.object(tm, "CHECKOUT_SERVICE_KEY", ""),
            mock.patch.object(tm, "_get_project_prefix", return_value="ENC"),
            mock.patch.object(tm, "_next_record_id", return_value="ENC-TSK-999"),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def create(self, components=None, record_type="task", evt=None, **extra):
        body = {"title": "scope task", "acceptance_criteria": [{"description": "x"}], **extra}
        if components is not None:
            body["components"] = components
        return tm._handle_create_record("enceladus", record_type, body, event=evt or MCP)

    def set(self, field, value, evt=MCP, claims=None, provider="codex", record_id=TASK, **extra):
        body = {"field": field, "value": value, "provider": provider, **extra}
        return tm._handle_update_field("enceladus", "task", record_id, body,
                                       event=evt, claims=claims or INTERNAL)


class ComponentsAtCreateAndSet(Base):
    def test_at3_an_unregistered_id_is_refused_at_create_and_nothing_is_written(self):
        self.ddb.mode("*", "enforce")
        response = self.create(["comp-api", "comp-nowhere"])
        self.assertEqual((response["statusCode"], code_of(response)), (400, "COMPONENT_NOT_REGISTERED"))
        self.assertIn("comp-nowhere", body_of(response)["error"])
        self.assertEqual((self.ddb.puts, self.ddb.updates), ([], []))

    def test_at3_an_unregistered_id_is_refused_at_set_and_nothing_is_written(self):
        self.ddb.mode("*", "enforce")
        self.ddb.task()
        response = self.set("components", ["comp-nowhere"])
        self.assertEqual((response["statusCode"], code_of(response)), (400, "COMPONENT_NOT_REGISTERED"))
        self.assertEqual(self.ddb.updates, [])

    def test_a_proposal_rejected_or_archived_row_is_not_live(self):
        self.ddb.mode("*", "enforce")
        self.ddb.task()
        for cid in ("comp-gone", "comp-no", "comp-idea", "proposal-1", "ownership-mode#*"):
            response = self.set("components", [cid])
            self.assertEqual(code_of(response), "COMPONENT_NOT_REGISTERED", cid)
        # deprecated is not one of the three states of contract section 10
        self.assertEqual(self.set("components", ["comp-old"])["statusCode"], 200)

    def test_at10_another_projects_documentation_component_is_refused_at_create_and_set(self):
        self.ddb.mode("*", "enforce")
        self.ddb.task()
        for response in (self.create(["comp-devops-docs"]), self.set("components", ["comp-devops-docs"])):
            self.assertEqual((response["statusCode"], code_of(response)), (400, "DOCUMENTATION_COMPONENT_FOREIGN"))
        self.assertEqual((self.ddb.puts, self.ddb.updates), ([], []))
        # its own project's documentation component, and another project's code component, pass
        self.assertEqual(self.set("components", ["comp-docs", "comp-devops-code"])["statusCode"], 200)

    def test_a_no_code_meta_row_is_documentation_class(self):
        self.ddb.mode("*", "enforce")
        self.ddb.component("comp-devops-meta", project="devops",
                           required_transition_type="no_code", component_class="meta")
        self.ddb.task()
        self.assertEqual(code_of(self.set("components", ["comp-devops-meta"])), "DOCUMENTATION_COMPONENT_FOREIGN")

    def test_at12_with_no_mode_row_the_check_logs_and_accepts(self):
        self.ddb.task()
        with self.assertLogs(level="INFO") as logs:
            created = self.create(["comp-nowhere"])
            changed = self.set("components", ["comp-devops-docs"])
        self.assertEqual((created["statusCode"], changed["statusCode"]), (201, 200), created["body"])
        lines = [m for m in logs.output if "[SCOPE] point=" in m]
        self.assertIn("point=tracker.create mode=observe", lines[0])
        self.assertIn("codes=COMPONENT_NOT_REGISTERED", lines[0])
        self.assertIn("point=tracker.set mode=observe", lines[1])
        self.assertIn(f"task={TASK}", lines[1])
        self.assertIn("codes=DOCUMENTATION_COMPONENT_FOREIGN", lines[1])
        self.assertEqual(self.ddb.stored_value(), ["comp-devops-docs"])

    def test_off_reads_no_component_and_logs_nothing(self):
        self.ddb.mode("*", "off")
        self.ddb.task()
        self.assertEqual(self.set("components", ["comp-nowhere", "comp-api"])["statusCode"], 200)
        self.assertEqual([name for name, _ in self.ddb.reads], ["get_item"])  # the mode row only

    def test_an_unknown_mode_value_is_observe(self):
        self.ddb.mode("*", "refuse-everything")
        self.ddb.task()
        self.assertEqual(self.set("components", ["comp-nowhere"])["statusCode"], 200)

    def test_a_row_of_another_kind_is_not_a_mode(self):
        self.ddb.components["ownership-mode#*"] = typed({"component_id": "ownership-mode#*", "mode": "enforce"})
        self.ddb.task()
        self.assertEqual(self.set("components", ["comp-nowhere"])["statusCode"], 200)

    def test_a_value_that_is_not_a_list_of_ids(self):
        self.ddb.task()
        for value in ({"a": 1}, 7, ["comp-api", 7]):
            self.assertEqual(self.set("components", value)["statusCode"], 200, value)  # observe
        self.ddb.mode("*", "enforce")
        for value in ({"a": 1}, 7, ["comp-api", 7]):
            response = self.set("components", value)
            self.assertEqual((response["statusCode"], code_of(response)), (400, "INVALID_INPUT"), value)

    def test_a_json_string_is_stored_as_the_list_it_holds(self):
        self.ddb.task()
        for given, stored in (('["comp-api", " comp-web "]', ["comp-api", "comp-web"]),
                              ("comp-api", ["comp-api"]), ("", []), (["comp-api", ""], ["comp-api"])):
            self.assertEqual(self.set("components", given)["statusCode"], 200, given)
            self.assertEqual(self.ddb.stored_value(), stored, given)

    def test_repeated_ids_are_read_once_and_an_empty_list_reads_no_component(self):
        self.ddb.mode("*", "enforce")
        self.ddb.task()
        self.assertEqual(self.set("components", ["comp-api", "comp-api", "comp-web"])["statusCode"], 200)
        self.ddb.reads.clear()
        self.assertEqual(self.set("components", [])["statusCode"], 200)
        self.assertEqual([name for name, _ in self.ddb.reads], ["get_item"])

    def test_only_tasks_are_checked(self):
        self.ddb.mode("*", "enforce")
        self.assertNotIn("COMPONENT_NOT_REGISTERED",
                         self.create(["comp-nowhere"], record_type="issue").get("body", ""))
        self.assertEqual(self.ddb.reads, [])

    def test_a_read_error_never_refuses(self):
        self.ddb.task()
        self.ddb.mode("*", "enforce")
        for failing in ({"get_item"}, {"batch_get_item"}):
            self.ddb.fail = failing
            with self.assertLogs(level="WARNING") as logs:
                response = self.set("components", ["comp-nowhere", "comp-other"])
            self.assertEqual(response["statusCode"], 200, failing)
            self.assertTrue(any("[SCOPE] error=" in m for m in logs.output), failing)

    def test_keys_left_unprocessed_are_a_read_error(self):
        self.ddb.mode("*", "enforce")
        self.ddb.task()
        self.ddb.batch_get_item = lambda RequestItems: {"Responses": {}, "UnprocessedKeys": RequestItems}
        self.assertEqual(self.set("components", ["comp-nowhere", "comp-other"])["statusCode"], 200)

    def test_each_dependency_raising_leaves_the_write_as_it_was(self):
        self.ddb.task()
        boom = mock.Mock(side_effect=RuntimeError("boom"))
        for target, name in ((scope, "coerce_components"), (scope, "load_mode"),
                             (scope, "_component_problems"), (scope.component_ownership, "ownership_class")):
            with mock.patch.object(target, name, boom):
                self.assertEqual(self.set("components", ["comp-api"])["statusCode"], 200, name)
                self.assertEqual(self.create(["comp-api"])["statusCode"], 201, name)


class FieldsOnlyTheCheckoutServiceWrites(Base):
    VALUES = {
        "checkout_components": ["comp-api"],
        "scope_evidence": {f"{REPO.lower()}|committed": {"result": "pass", "files": 1}},
        "scope_latch": {"repo": REPO.lower(), "head": "a" * 40},
        "scope_corrections": 1,
    }

    def test_the_four_fields_are_the_contract_ones(self):
        self.assertEqual(sorted(scope.SCOPE_FIELDS), sorted(self.VALUES))

    def test_only_the_checkout_service_sends_the_marker(self):
        """The marker proves the caller only while no other function's code sets it."""
        root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
        found = set()
        for top in ("backend/lambda", "tools/enceladus-mcp-server"):
            for folder, dirs, files in os.walk(os.path.join(root, top)):
                dirs[:] = [d for d in dirs if d not in ("node_modules", "__pycache__", "dist", "build")]
                for name in files:
                    if not name.endswith(".py") or name.startswith("test_"):
                        continue
                    with open(os.path.join(folder, name), encoding="utf-8") as handle:
                        text = handle.read()
                    if scope.INTERNAL_CALLER_KEY in text or "INTERNAL_CALLER_KEY" in text:
                        found.add(os.path.relpath(folder, root).replace(os.sep, "/"))
        self.assertIn("backend/lambda/tracker_mutation", found)
        self.assertLessEqual(found, {"backend/lambda/tracker_mutation", "backend/lambda/checkout_service"})

    def test_create_refuses_them_from_anyone(self):
        for field, value in self.VALUES.items():
            for evt in (MCP, SHARED_KEY_HTTP, DIRECT):
                response = self.create(evt=evt, **{field: value})
                self.assertEqual((response["statusCode"], code_of(response)), (400, "RESERVED_FIELD"), field)
        self.assertEqual(self.ddb.puts, [])

    def test_the_marker_is_the_one_the_contract_names(self):
        self.assertEqual({scope.INTERNAL_CALLER_KEY: scope.CHECKOUT_SERVICE_CALLER}, MARKER)

    def test_set_refuses_everyone_but_the_direct_invoke(self):
        self.ddb.task()
        callers = [(MCP, INTERNAL), (SHARED_KEY_HTTP, INTERNAL), (event("Mozilla/5.0"), HUMAN),
                   (None, INTERNAL), *((forged, INTERNAL) for forged in FORGED)]
        for field, value in self.VALUES.items():
            for evt, claims in callers:
                response = self.set(field, value, evt=evt, claims=claims)
                self.assertEqual((response["statusCode"], code_of(response)), (400, "RESERVED_FIELD"),
                                 (field, evt))
        self.assertEqual(self.ddb.updates, [])

    def test_set_accepts_the_direct_invoke(self):
        self.ddb.task()
        for field, value in self.VALUES.items():
            response = self.set(field, value, evt=DIRECT)
            self.assertEqual(response["statusCode"], 200, (field, response["body"]))
            self.assertEqual(self.ddb.stored_value(), value, field)

    def test_with_the_key_configured_its_header_writes_them_too(self):
        self.ddb.task()
        with mock.patch.object(tm, "CHECKOUT_SERVICE_KEY", "k1"):
            for field, value in self.VALUES.items():
                for evt in (SHARED_KEY_HTTP, event(key_header="wrong"), None, *FORGED):
                    self.assertEqual(code_of(self.set(field, value, evt=evt)), "RESERVED_FIELD", field)
                for evt in (event(MCP_UA, key_header="k1"), DIRECT):
                    self.assertEqual(self.set(field, value, evt=evt)["statusCode"], 200, field)

    def test_an_escalation_override_never_writes_them(self):
        self.assertLessEqual(set(scope.SCOPE_FIELDS), tm._RESERVED_OVERRIDE_PATHS)
        self.ddb.task()
        escalation = {"item_id": "ENC-ESC-001", "payload": {
            "target_status": "committed",
            "field_values": {**self.VALUES, "components": ["comp-nowhere"]}}}
        with self.assertLogs(level="INFO") as logs, \
                mock.patch.object(tm, "_sequencing_parts_or_governed",
                                  return_value=(", write_kind = :wk", {":wk": {"S": "governed"}})):
            result = tm._apply_direct_state_override(
                "enceladus", escalation, {"record_type": "task", "item_id": TASK, "status": "in-progress"})
        names = set(self.ddb.updates[-1]["ExpressionAttributeNames"].values())
        self.assertFalse(names & set(scope.SCOPE_FIELDS))
        self.assertIn("components", names)
        self.assertLessEqual(set(scope.SCOPE_FIELDS), set(result["after"]["dropped_field_values"]))
        self.assertTrue(any("point=escalation.apply" in m for m in logs.output))


class Latched(Base):
    LATCH = {"repo": REPO.lower(), "head": "b" * 40, "point": "committed",
             "codes": ["SCOPE_OUTSIDE"], "manifest_hash": "h", "set_at": "2026-12-24T00:00:00Z"}

    def setUp(self):
        super().setUp()
        self.setUp_task()

    def setUp_task(self):
        self.ddb.task(scope_latch=self.LATCH, active_agent_session=True,
                      active_agent_session_id="codex")

    def test_in_enforce_tracker_set_is_refused_to_everyone_but_the_checkout_service(self):
        self.ddb.mode(REPO, "enforce")
        for evt, claims in ((MCP, INTERNAL), (SHARED_KEY_HTTP, INTERNAL), (event("Mozilla/5.0"), HUMAN),
                            *((forged, INTERNAL) for forged in FORGED)):
            for field, value in (("priority", "P1"), ("transition_type", "code_only"), ("title", "x"),
                                 ("components_note", "x"), ("status", "pr")):
                response = self.set(field, value, evt=evt, claims=claims)
                self.assertEqual((response["statusCode"], code_of(response)), (409, "SCOPE_LATCHED"), field)
        self.assertEqual(self.ddb.updates, [])
        message = body_of(self.set("priority", "P1"))["error"]
        for part in ("bbbbbbbbbbbb", REPO.lower(), "push a new commit"):
            self.assertIn(part, message)
        # ENC-ISS-A46: the second way out, in the order that works
        steps = [message.index(part) for part in
                 ("set the task's components", "field components", "release the task", "check it out again")]
        self.assertEqual(steps, sorted(steps))

    def test_the_components_can_be_corrected_and_the_latch_stays(self):
        """ENC-TSK-U28-0J: a checkout pins the list, so it has to be right before the next one."""
        self.ddb.mode(REPO, "enforce")
        response = self.set("components", ["comp-api", "comp-web"])  # by the session that holds the task
        self.assertEqual(response["statusCode"], 200, response["body"])
        self.assertEqual(self.ddb.stored_value(), ["comp-api", "comp-web"])
        self.assertNotIn("scope_latch", json.dumps(self.ddb.updates))
        self.assertEqual(code_of(self.set("priority", "P1")), "SCOPE_LATCHED")
        self.ddb.task(scope_latch=self.LATCH)  # released: any session, as for every task that nobody holds
        self.assertEqual(self.set("components", ["comp-web"], provider="another")["statusCode"], 200)

    def test_a_correction_keeps_every_other_rule_of_the_field(self):
        self.ddb.mode(REPO, "enforce")
        self.ddb.mode("*", "enforce")
        self.assertNotEqual(self.set("components", ["comp-web"], provider="another")["statusCode"], 200)
        self.assertEqual(code_of(self.set("components", ["comp-nowhere"])), "COMPONENT_NOT_REGISTERED")
        self.assertEqual(code_of(self.set("components", ["comp-devops-docs"])), "DOCUMENTATION_COMPONENT_FOREIGN")
        self.assertEqual(self.ddb.updates, [])

    def test_a_task_in_work_at_the_switch_is_not_refused_until_the_exemption_ends(self):
        """R5.2, ENC-TSK-U28-0E."""
        def moment(days):
            return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")

        listed = {"exempt_tasks": [TASK], "enforce_since": moment(-1), "exempt_until": moment(13)}
        for repo, field, value in ((REPO, "priority", "P1"), ("*", "components", ["comp-nowhere"])):
            for over, status in ((listed, 200), ({**listed, "exempt_tasks": ["ENC-TSK-002"]}, 0),
                                 ({**listed, "exempt_until": moment(-1)}, 0)):
                self.ddb.mode(repo, "enforce", **over)
                code = self.set(field, value)["statusCode"]
                self.assertEqual(code == 200, status == 200, (repo, over))
            self.ddb.mode(repo, "enforce", **listed)
            self.ddb.task(scope_latch=self.LATCH, active_agent_session=True, active_agent_session_id="codex",
                          closed_at=moment(0))  # closed after the switch and opened again: a new piece of work
            self.assertNotEqual(self.set(field, value)["statusCode"], 200, repo)
            self.ddb.mode(repo, "observe")
            self.setUp_task()
        self.ddb.mode("*", "enforce", **listed)
        self.assertEqual(code_of(self.create(["comp-nowhere"])), "COMPONENT_NOT_REGISTERED")  # a new task never is

    def test_the_checkout_service_passes_and_clears_it(self):
        self.ddb.mode(REPO, "enforce")
        self.assertEqual(self.set("priority", "P1", evt=DIRECT)["statusCode"], 200)
        self.assertEqual(self.set("scope_latch", None, evt=DIRECT)["statusCode"], 200)
        self.assertIsNone(self.ddb.stored_value())

    def test_release_and_checkout_stay_open(self):
        self.ddb.mode(REPO, "enforce")
        released = tm._handle_release("enceladus", "task", TASK, {"provider": "codex"}, event=DIRECT)
        self.assertEqual(released["statusCode"], 200, released["body"])
        self.ddb.task(scope_latch=self.LATCH)
        checked_out = tm._handle_checkout("enceladus", "task", TASK, {"provider": "codex"}, event=DIRECT)
        self.assertEqual(checked_out["statusCode"], 200, checked_out["body"])

    def test_ios_signed_in_advance_stays(self):
        self.ddb.mode(REPO, "enforce")
        with mock.patch.object(tm, "_apply_user_initiated_advance", return_value={"statusCode": 200}) as advance:
            response = self.set("status", "open", evt=event("Mozilla/5.0"), claims=HUMAN,
                                transition_evidence={"user_initiated": True, "user_note": "n"})
        self.assertEqual(response["statusCode"], 200)
        advance.assert_called_once()

    def test_observe_off_and_no_mode_row_refuse_nothing(self):
        for mode in (None, "observe", "off"):
            if mode:
                self.ddb.mode(REPO, mode)
            self.assertEqual(self.set("priority", "P1")["statusCode"], 200, mode)

    def test_a_read_error_or_a_raise_never_refuses(self):
        self.ddb.mode(REPO, "enforce")
        self.ddb.fail = {"get_item"}
        self.assertEqual(self.set("priority", "P1")["statusCode"], 200)
        self.ddb.fail = set()
        with mock.patch.object(scope, "load_mode", side_effect=RuntimeError("boom")), \
                self.assertLogs(level="WARNING") as logs:
            self.assertEqual(self.set("priority", "P1")["statusCode"], 200)
        self.assertTrue(any("[SCOPE] error=" in m for m in logs.output))

    def test_no_latch_an_empty_one_or_a_cleared_one_reads_no_mode(self):
        self.ddb.mode(REPO, "enforce")
        for latch in (None, "", {}):
            self.ddb.task(scope_latch=latch)
            self.ddb.reads.clear()
            self.assertEqual(self.set("priority", "P1")["statusCode"], 200, latch)
            self.assertEqual(self.ddb.reads, [], latch)


class ThroughTheRoute(Base):
    """The same rules through lambda_handler, with the shared internal key."""

    BASE = "/api/v1/tracker/enceladus/task"

    def call(self, method, path, body, headers=None, top=None, query=None):
        request = {
            "requestContext": {"http": {"method": method, "userAgent": MCP_UA}},
            "rawPath": path, "body": json.dumps(body),
            "headers": {"x-coordination-internal-key": "test-key", **(headers or {})},
            **({"queryStringParameters": query} if query else {}),
            **(top or {}),
        }
        with mock.patch.object(tm, "COORDINATION_INTERNAL_API_KEYS", ("test-key",)), \
                mock.patch.object(tm, "_internal_key_has_scopes", return_value=True), \
                mock.patch.object(tm, "_validate_project_exists", return_value=None), \
                mock.patch.object(tm, "_verify_governance_hash", return_value=None):
            return tm.lambda_handler(request, None)

    def patch_field(self, field, value, **kwargs):
        return self.call("PATCH", f"{self.BASE}/{TASK}",
                         {"field": field, "value": value, "provider": "codex"}, **kwargs)

    def test_create_and_set(self):
        self.ddb.mode("*", "enforce")
        self.ddb.task()
        created = self.call("POST", self.BASE, {"title": "t", "acceptance_criteria": [{"description": "x"}],
                                                "components": ["comp-nowhere"]})
        self.assertEqual(code_of(created), "COMPONENT_NOT_REGISTERED", created["body"])
        changed = self.patch_field("components", ["comp-nowhere"])
        self.assertEqual(code_of(changed), "COMPONENT_NOT_REGISTERED", changed["body"])

    def test_the_shared_key_over_http_writes_none_of_the_four_fields(self):
        self.ddb.task()
        for field, value in FieldsOnlyTheCheckoutServiceWrites.VALUES.items():
            for kwargs in ({}, {"headers": MARKER}, {"query": MARKER}):
                response = self.patch_field(field, value, **kwargs)
                self.assertEqual(code_of(response), "RESERVED_FIELD", (field, response["body"]))
            in_body = self.call("PATCH", f"{self.BASE}/{TASK}",
                                {"field": field, "value": value, "provider": "codex", **MARKER})
            self.assertEqual(code_of(in_body), "RESERVED_FIELD", (field, in_body["body"]))
        self.assertEqual(self.ddb.updates, [])

    def test_the_shared_key_over_http_does_not_pass_a_latch(self):
        self.ddb.mode(REPO, "enforce")
        self.ddb.task(scope_latch=Latched.LATCH)
        for kwargs in ({}, {"headers": MARKER}, {"query": MARKER}):
            response = self.patch_field("priority", "P1", **kwargs)
            self.assertEqual((response["statusCode"], code_of(response)), (409, "SCOPE_LATCHED"),
                             response["body"])
        self.assertEqual(self.ddb.updates, [])

    def test_the_direct_event_is_accepted(self):
        self.ddb.mode(REPO, "enforce")
        self.ddb.task(scope_latch=Latched.LATCH)
        for field, value in (("priority", "P1"), ("scope_latch", None), ("scope_corrections", 1)):
            response = self.patch_field(field, value, top=MARKER)
            self.assertEqual(response["statusCode"], 200, (field, response["body"]))

    def test_the_shared_key_moves_no_task_status(self):
        """ENC-TSK-U28-0I, side door 1. CHECKOUT_SERVICE_KEY is unset here, as on both planes."""
        evidence = {"live_validation_evidence": "seen", "commit_sha": "a" * 40, "merge_evidence": "m"}
        for current, target in (("open", "in-progress"), ("in-progress", "coding-complete"), ("deploy-success", "closed"),
                                ("in-progress", "in-progress"), ("closed", "open"), ("pr", "Merged-Main")):
            self.ddb.task(status=current, active_agent_session=True, active_agent_session_id="codex")
            for kwargs in ({}, {"headers": MARKER}, {"query": MARKER}, {"top": {"enceladus_internal_caller": "io"}}):
                response = self.call("PATCH", f"{self.BASE}/{TASK}", {
                    "field": "status", "value": target, "provider": "codex", "transition_evidence": evidence,
                    **MARKER}, **kwargs)
                self.assertEqual((response["statusCode"], code_of(response)), (403, "CHECKOUT_SERVICE_REQUIRED"),
                                 (current, target, response["body"]))
                self.assertFalse(body_of(response)["error_envelope"]["retryable"])
        # what a signed-in person may do is no way in for the key either
        claimed = self.call("PATCH", f"{self.BASE}/{TASK}", {
            "field": "status", "value": "open", "provider": "codex",
            "transition_evidence": {"user_initiated": True, "user_note": "n"}})
        self.assertEqual(claimed["statusCode"], 403, claimed["body"])
        self.assertEqual(self.ddb.updates, [])

    def test_the_checkout_service_still_moves_it(self):
        self.ddb.task(active_agent_session=True, active_agent_session_id="codex")
        response = self.patch_field("status", "coding-complete", top=MARKER)
        self.assertEqual(response["statusCode"], 200, response["body"])
        self.assertEqual(self.ddb.stored_value(), "coding-complete")

    #: The three ways to name a release or a checkout of a task at the tracker.
    def holder_calls(self, value, **kwargs):
        method = "POST" if value else "DELETE"
        yield self.call(method, f"{self.BASE}/{TASK}/checkout", {"provider": "codex", **MARKER}, **kwargs)
        yield self.patch_field("active_agent_session", value, **kwargs)
        yield self.call("PATCH", f"{self.BASE}/{TASK}", {"field": "active_agent_session", "value": value,
                                                          "provider": "ENC-SES-1", "sci": "SCI-" + "a" * 32}, **kwargs)

    def test_the_shared_key_neither_releases_nor_checks_out_a_task(self):
        """ENC-TSK-U28-0P: the checkout service asks for the holder's claim, the tracker cannot."""
        for value in (False, True):
            self.ddb.task(active_agent_session=not value, active_agent_session_id="" if value else "ENC-SES-1")
            for kwargs in ({}, {"headers": MARKER}, {"query": MARKER}, {"top": {"enceladus_internal_caller": "io"}}):
                for response in self.holder_calls(value, **kwargs):
                    self.assertEqual((response["statusCode"], code_of(response)), (403, "CHECKOUT_SERVICE_REQUIRED"),
                                     (value, kwargs, response["body"]))
        # the heartbeat of the session that asked is all that is written (as before any refusal)
        self.assertEqual({u["TableName"] for u in self.ddb.updates}, {tm.AGENT_SESSIONS_TABLE})

    def test_the_checkout_service_and_a_signed_in_person_do(self):
        for value in (False, True):
            for who in ("service", "person"):
                self.ddb.task(active_agent_session=not value, active_agent_session_id="" if value else "ENC-SES-1")
                self.ddb.updates.clear()
                if who == "service":
                    method = "POST" if value else "DELETE"
                    response = self.call(method, f"{self.BASE}/{TASK}/checkout", {"provider": "codex"}, top=MARKER)
                else:
                    with mock.patch.object(tm, "_authenticate", return_value=(HUMAN, None)):
                        response = self.call("POST" if value else "DELETE", f"{self.BASE}/{TASK}/checkout",
                                             {"provider": "io"})
                self.assertEqual(response["statusCode"], 200, (value, who, response["body"]))
                self.assertEqual(len([u for u in self.ddb.updates if u["Key"]["record_id"]["S"] != "counter#version_seq"]), 1, (value, who))

    def test_the_sign_in_made_for_agents_is_no_person(self):
        """Release, checkout, close, reopen and user_initiated each change who holds a task or lift the hold."""
        no_person = (AGENT_USER, {**HUMAN, "email": ""}, {**HUMAN, "token_use": "access"}, {"sub": "x"})
        note = {"user_initiated": True, "user_note": "n"}
        for claims in no_person:
            self.ddb.task(status="in-progress", active_agent_session=True, active_agent_session_id="ENC-SES-1")
            with mock.patch.object(tm, "_authenticate", return_value=(claims, None)):
                answers = [
                    self.call("DELETE", f"{self.BASE}/{TASK}/checkout", {"provider": "io"}),
                    self.call("POST", f"{self.BASE}/{TASK}/checkout", {"provider": "io"}),
                    self.patch_field("active_agent_session", False),
                    self.call("PATCH", f"{self.BASE}/{TASK}", {"action": "close"}),
                    self.call("PATCH", f"{self.BASE}/{TASK}", {"action": "reopen"}),
                    self.call("PATCH", f"{self.BASE}/{TASK}", {
                        "field": "status", "value": "closed", "provider": "io", "transition_evidence": note}),
                ]
            self.assertEqual([a["statusCode"] for a in answers], [403] * 6, claims)
        self.assertEqual(self.ddb.updates, [])

    def test_nobody_writes_the_fields_that_record_the_holder(self):
        self.ddb.task(active_agent_session=True, active_agent_session_id="ENC-SES-1")
        self.assertEqual(len(tm._TASK_HOLDER_FIELDS), 7)
        for field in sorted(tm._TASK_HOLDER_FIELDS):
            for kwargs in ({}, {"top": MARKER}):
                response = self.patch_field(field, "ENC-SES-2", **kwargs)
                self.assertEqual((response["statusCode"], code_of(response)), (400, "RESERVED_FIELD"),
                                 (field, response["body"]))
        self.assertEqual(self.ddb.updates, [])

    def test_another_record_types_holder_is_not_touched_by_this(self):
        self.ddb.records[("enceladus", "plan#ENC-PLN-001")] = typed({
            "project_id": "enceladus", "record_id": "plan#ENC-PLN-001", "item_id": "ENC-PLN-001",
            "status": "started", "record_type": "plan", "sync_version": 1, "history": [],
            "active_agent_session": True, "active_agent_session_id": "codex"})
        response = self.call("DELETE", "/api/v1/tracker/enceladus/plan/ENC-PLN-001/checkout", {"provider": "codex"})
        self.assertNotIn("CHECKOUT_SERVICE_REQUIRED", response["body"])

    def test_another_record_types_status_is_not_touched_by_this(self):
        self.ddb.records[("enceladus", "issue#ENC-ISS-001")] = typed({
            "project_id": "enceladus", "record_id": "issue#ENC-ISS-001", "item_id": "ENC-ISS-001",
            "status": "open", "record_type": "issue", "sync_version": 1, "history": []})
        path = "/api/v1/tracker/enceladus/issue/ENC-ISS-001"
        for body in ({"field": "status", "value": "in-progress", "provider": "codex"}, {"action": "close"}):
            response = self.call("PATCH", path, body)
            self.assertNotIn("CHECKOUT_SERVICE_REQUIRED", response["body"])
        self.assertEqual(response["statusCode"], 200, response["body"])

    def test_the_shared_key_neither_closes_nor_reopens_a_task(self):
        """ENC-TSK-U28-0I, side door 2: the app's own route, which runs no gate of the lifecycle."""
        self.ddb.mode(REPO, "enforce")
        for status, action in (("in-progress", "close"), ("closed", "reopen")):
            self.ddb.task(status=status, scope_latch=Latched.LATCH)
            for kwargs in ({}, {"headers": MARKER}, {"query": MARKER}, {"top": MARKER}):
                response = self.call("PATCH", f"{self.BASE}/{TASK}", {"action": action, **MARKER}, **kwargs)
                self.assertEqual((response["statusCode"], code_of(response)), (403, "CHECKOUT_SERVICE_REQUIRED"),
                                 (action, response["body"]))
            self.assertEqual(self.ddb.updates, [])
            with mock.patch.object(tm, "_authenticate", return_value=(HUMAN, None)), \
                    mock.patch.object(tm, "_emit_reopen_event"):
                response = self.call("PATCH", f"{self.BASE}/{TASK}", {"action": action})
            self.assertEqual(response["statusCode"], 200, response["body"])
            self.ddb.updates.clear()
        for action in ("note", "worklog"):
            response = self.call("PATCH", f"{self.BASE}/{TASK}", {"action": action, "note": "a line"})
            self.assertEqual(response["statusCode"], 200, (action, response["body"]))


class Packaging(unittest.TestCase):
    def test_the_ownership_rules_are_vendored_not_copied(self):
        with open(os.path.join(_HERE, ".build_extras"), encoding="utf-8") as handle:
            lines = [line.strip() for line in handle if line.strip() and not line.startswith("#")]
        self.assertIn("backend/lambda/coordination_api/component_ownership.py", lines)
        self.assertFalse(os.path.exists(os.path.join(_HERE, "component_ownership.py")))

    def test_the_mode_key_and_record_kind_are_the_writers(self):
        import component_ownership_store as store

        for repo in ("*", "NX-2021-L/Enceladus"):
            self.assertEqual(scope.mode_key(repo), store.scope_mode_key(repo))
        self.assertEqual(scope._MODE_RECORD_KIND, store.SCOPE_MODE_RECORD_KIND)
        self.assertEqual(scope._MODES, store.SCOPE_MODES)


class Template(unittest.TestCase):
    """The one grant and the one setting (contract section 10)."""

    @classmethod
    def setUpClass(cls):
        import yaml

        class Loader(yaml.SafeLoader):
            pass

        def keep(loader, suffix, node):
            if isinstance(node, yaml.ScalarNode):
                return {suffix: loader.construct_scalar(node)}
            if isinstance(node, yaml.SequenceNode):
                return {suffix: loader.construct_sequence(node, deep=True)}
            return {suffix: loader.construct_mapping(node, deep=True)}

        Loader.add_multi_constructor("!", keep)
        path = os.path.join(_HERE, "..", "..", "..", "infrastructure", "cloudformation", "02-compute.yaml")
        with open(path, encoding="utf-8") as handle:
            cls.resources = yaml.load(handle, Loader=Loader)["Resources"]

    def test_the_function_names_the_registry_of_its_own_plane(self):
        variables = self.resources["TrackerMutationFunction"]["Properties"]["Environment"]["Variables"]
        self.assertEqual(variables["COMPONENTS_TABLE"], {"Sub": "component-registry${EnvironmentSuffix}"})

    def test_the_role_reads_items_of_that_table_and_nothing_more(self):
        policies = self.resources["TrackerMutationRole"]["Properties"]["Policies"]
        found = [(p["PolicyName"], s) for p in policies for s in p["PolicyDocument"]["Statement"]
                 if "component-registry" in json.dumps(s)]
        self.assertEqual(len(found), 1)
        name, statement = found[0]
        self.assertEqual(name, "tracker-dynamodb")
        self.assertEqual(statement["Action"], ["dynamodb:GetItem", "dynamodb:BatchGetItem"])
        self.assertEqual(statement["Resource"], [{"Sub": (
            "arn:aws:dynamodb:${AWS::Region}:${AWS::AccountId}:table/component-registry${EnvironmentSuffix}")}])


COMMIT, MERGE, AT = "a" * 40, "b" * 40, "2026-12-31T09:00:00Z"
TRAIN = "TRN-app-main-1"


class TheTrainActor(Base):
    """ENC-TSK-V49 (BRD DOC-90586B972525 3.3.3, AC-14, AC-18 and AC-19 as amended by A-4)."""

    def setUp(self):
        super().setUp()
        self.commits = []
        for patcher in (mock.patch.object(tm, "_s28_commit", side_effect=lambda table, ops: self.commits.append(ops)),
                        mock.patch.object(tm, "_arc_walker_enabled", return_value=True)):
            patcher.start()
            self.addCleanup(patcher.stop)
        walker = mock.patch.object(tm, "_arc_walk_after_advance", return_value=None)
        self.walk = walker.start()
        self.addCleanup(walker.stop)

    def rides(self, train_id=TRAIN, state="riding", task_id=TASK):
        self.ddb.trains[f"TRAIN_TASK#{task_id}"] = {"doc": {"S": json.dumps({"state": state, "train_id": train_id, "project_id": "enceladus"})}}

    def train(self, state="open", result="merged", merge_sha=None, **over):
        self.rides()
        doc = {"train_id": TRAIN, "state": state, "pr_number": 41, "conductor_session": "ENC-SES-LEAD",
               "merge": {"merge_sha": merge_sha, "merged_at": AT} if merge_sha else None,
               "lanes": [{"task_id": TASK, "project_id": "enceladus", "commit_sha": COMMIT, "result": result}], **over}
        self.ddb.trains[f"TRAIN#{TRAIN}"] = {"rev": {"N": "3"}, "doc": {"S": json.dumps(doc)}}

    def move(self, target, evidence=None, evt=DIRECT, record_id=TASK, **over):
        body = {"field": "status", "value": target, "provider": "system:train", "train_id": TRAIN,
                "conductor_session": "ENC-SES-LEAD", "transition_evidence": evidence or {}, **over}
        return tm._handle_update_field("enceladus", "task", record_id, body, event=evt, claims=INTERNAL)

    def log(self, text="[INFO] [TRAIN-DEPARTED] x", evt=DIRECT, record_type="task", **over):
        body = {"description": text, "provider": "system:train", "train_id": TRAIN, "conductor_session": "ENC-SES-LEAD", **over}
        return tm._handle_log("enceladus", record_type, TASK, body, event=evt)

    def refused(self, response, words=""):
        self.assertEqual((response["statusCode"], code_of(response)), (403, "TRAIN_ACTOR_REFUSED"), response["body"])
        self.assertIn(words, response["body"])
        self.assertEqual((self.commits, self.ddb.updates, self.ddb.puts), ([], [], []))

    def ok(self, response):
        self.assertEqual(response["statusCode"], 200, response["body"])

    PR = {"pr_id": 41, "pr_url": "https://github.example/41"}
    MERGED = {"pr_id": 41, "merge_sha": MERGE, "merged_at": AT}

    def test_a_task_on_a_train_moves_to_pr_and_to_merged_main_whoever_holds_it(self):
        for holder in ({}, {"active_agent_session": True, "active_agent_session_id": "ENC-SES-9"}):  # AC-18: no holder
            self.commits.clear()
            self.train()
            self.ddb.task(status="committed", commit_sha=COMMIT, **holder)
            self.ok(self.move("pr", self.PR))
            self.train(merge_sha=MERGE, state="merging")
            self.ddb.task(status="pr", commit_sha=COMMIT, **holder)
            self.ok(self.move("merged-main", self.MERGED))
            self.assertEqual(len(self.commits), 2)
            stored = json.loads(self.commits[1][0]["Update"]["ExpressionAttributeValues"][":merge_ev"]["S"])
            self.assertEqual(stored, {"pr_id": 41, "merged_at": AT, "merge_commit_sha": MERGE, "train_id": TRAIN})
            self.walk.assert_not_called()
            for ops in self.commits:
                update = ops[0]["Update"]
                note = update["ExpressionAttributeValues"][":note"]["S"]
                self.assertIn(f"[train {TRAIN}, conductor ENC-SES-LEAD]", note)
                self.assertEqual(update["ConditionExpression"], "sync_version = :if_match_expected")
                self.assertNotIn("active_agent_session", update["UpdateExpression"])

    def test_every_deploy_state_the_close_and_every_other_move_are_refused(self):  # AC-19
        self.train(merge_sha=MERGE, state="merged")
        statuses = ["open", "in-progress", "coding-complete", "committed", "pr", "merged-main", "deploy-init",
                    "deploy-success", "coding-updates", "closed", "PR ", "Closed", ""]
        for now in statuses[:10]:
            for target in statuses:
                if (now, target) in (("committed", "pr"), ("pr", "merged-main"), ("pr", "committed")):
                    continue
                self.ddb.task(status=now, commit_sha=COMMIT)
                self.refused(self.move(target, self.MERGED), "does not move a task")

    def test_a_task_that_is_not_on_a_merged_train_does_not_reach_merged_main(self):  # AC-19
        self.ddb.task(status="pr", commit_sha=COMMIT)
        self.refused(self.move("merged-main", self.MERGED), "there is no train")
        self.train()
        self.refused(self.move("merged-main", self.MERGED), "is not merged")
        self.train(merge_sha=MERGE)
        self.ddb.task("ENC-TSK-002", status="pr", commit_sha=COMMIT)
        self.refused(self.move("merged-main", self.MERGED, record_id="ENC-TSK-002"), "is not on train")
        self.refused(self.move("merged-main", {**self.MERGED, "merge_sha": COMMIT}), "does not name the merge")
        self.refused(self.move("merged-main", {**self.MERGED, "pr_id": 42}), "pull request")
        self.refused(self.move("merged-main", self.MERGED, conductor_session="ENC-SES-OTHER"), "conductor")
        self.refused(self.move("merged-main", self.MERGED, conductor_session=None), "conductor")
        self.refused(self.move("merged-main", self.MERGED, train_id=""), "names no train")
        self.ddb.task(status="pr", commit_sha="c" * 40)
        self.refused(self.move("merged-main", self.MERGED), "another commit")
        self.ddb.task(status="pr", commit_sha=COMMIT)
        for result in ("dropped", "conflict", "waiting", "left", "refused"):
            self.train(merge_sha=MERGE, result=result)
            self.refused(self.move("merged-main", self.MERGED), "does not carry")

    def test_the_evidence_holds_only_what_the_move_needs(self):
        self.train(merge_sha=MERGE)
        self.ddb.task(status="pr", commit_sha=COMMIT)
        for extra in ("commit_sha", "deploy_evidence", "live_validation_evidence", "merge_evidence", "deployment_ref", "user_initiated"):
            self.refused(self.move("merged-main", {**self.MERGED, extra: "c" * 40}), "holds only")
        self.refused(self.move("merged-main", {**self.MERGED, "merged_at": "2026-12-30T09:00:00Z"}), "does not name the merge")

    def test_an_earlier_train_does_not_move_a_task_that_rides_a_later_one(self):
        self.train(state="abandoned")
        self.ddb.task(status="pr", commit_sha=COMMIT)
        self.rides("TRN-app-main-2")
        self.refused(self.move("committed", {"revert_reason": "late"}), "does not ride")
        self.rides(state="none")
        self.refused(self.move("committed", {"revert_reason": "late"}), "does not ride")
        self.train()
        self.ddb.task(status="committed", commit_sha=COMMIT)
        self.rides("TRN-app-main-2")
        self.refused(self.move("pr", self.PR), "does not ride")

    def test_a_denied_read_is_named_in_the_log(self):
        from botocore.exceptions import ClientError
        denied = ClientError({"Error": {"Code": "AccessDeniedException", "Message": "x"}}, "GetItem")
        with self.assertLogs(level="ERROR") as logs, self.assertRaises(tm.train_actor.TrainReadFailed):
            tm.train_actor._read(mock.Mock(get_item=mock.Mock(side_effect=denied)), "t", "TRAIN#x")
        self.assertIn("AccessDeniedException", logs.output[0])

    def test_a_task_goes_to_pr_only_with_an_open_train(self):
        self.ddb.task(status="committed", commit_sha=COMMIT)
        for state in ("assembling", "abandoned", "merged"):
            self.train(state=state)
            self.refused(self.move("pr", self.PR), "not open")
        self.train(pr_number=None)
        self.refused(self.move("pr", {}), "pull request")

    def test_a_task_goes_back_only_when_it_is_off_an_unmerged_train_and_with_a_reason(self):
        why = {"revert_reason": "its test fails"}
        self.ddb.task(status="pr", commit_sha=COMMIT)
        self.train()
        self.refused(self.move("committed", why), "still on train")
        self.train(result="dropped")
        self.refused(self.move("committed", {}), "reason")
        self.ok(self.move("committed", why))
        self.commits.clear()
        self.ddb.updates.clear()  # the sequence counter
        self.train(result="dropped", merge_sha=MERGE)
        self.refused(self.move("committed", why), "is merged")
        self.train(state="abandoned")
        self.ok(self.move("committed", why))

    def test_only_the_checkout_service_uses_the_name_and_only_for_status_and_worklog(self):
        self.train(merge_sha=MERGE)
        self.ddb.task(status="pr", commit_sha=COMMIT)
        keyed = event("Python-urllib/3.12", key_header="k")
        with mock.patch.object(tm, "CHECKOUT_SERVICE_KEY", "k"):  # the key over HTTP is not the direct invoke
            self.refused(self.move("merged-main", self.MERGED, evt=keyed), "reserved name")
        for forged in (MCP, SHARED_KEY_HTTP, *FORGED):
            self.refused(self.move("merged-main", self.MERGED, evt=forged), "reserved name")
            self.refused(self.log(evt=forged), "reserved name")
        self.refused(self.move("merged-main", self.MERGED, evt=MCP, provider="", write_source={"provider": "System:Train"}), "reserved")
        self.refused(self.move("merged-main", self.MERGED, evt=MCP, provider="codex", write_source={"channel": "system:train"}), "reserved")
        self.refused(self.log(record_type="plan"), "reserved name")
        self.refused(self.move("x", field="title"), "reserved name")
        self.refused(self.move("x", field="active_agent_session"), "reserved name")
        self.refused(self.move("", action="close"), "reserved name")

    def test_the_routes_that_write_anything_else_refuse_the_name(self):
        body = json.dumps({"title": "x", "provider": "system:train", "acceptance_criteria": [{"description": "x"}]})
        for method, path in (("POST", "/relationship"), ("DELETE", "/relationship"), ("POST", "/escalation"), ("POST", "/recipe"),
                             ("POST", "/recipe-run"), ("PATCH", "/plan/ENC-PLN-001"), ("POST", "/issue/ENC-ISS-001/log"), ("POST", "/task"), ("POST", f"/task/{TASK}/checkout"), ("DELETE", f"/task/{TASK}/checkout"),
                             ("POST", f"/task/{TASK}/acceptance-evidence"), ("POST", f"/task/{TASK}/lifecycle-backfill")):
            full = f"/api/v1/tracker/enceladus{path}"
            for spelling in (body, body.replace("train", "tr\\u0061in"), body.replace("system", "SYSTEM")):
                with mock.patch.object(tm, "_authenticate", return_value=(INTERNAL, None)), \
                        mock.patch.object(tm, "_validate_project_exists", return_value=None):
                    response = tm.lambda_handler({**DIRECT, "rawPath": full, "body": spelling, "queryStringParameters": {},
                                                  "requestContext": {"http": {"method": method, "path": full}}}, None)
                self.refused(response, "reserved name")

    def test_the_line_on_a_task_of_a_train_needs_no_holder(self):
        self.ddb.task(status="pr")
        self.refused(self.log(), "no train")
        self.train(result="dropped", state="abandoned")
        self.refused(self.log("[INFO] hello"), "tag")
        self.ok(self.log())
        self.assertIn(f"[train {TRAIN}, conductor ENC-SES-LEAD]", self.ddb.updates[-1]["ExpressionAttributeValues"][":note"]["S"])

    def test_the_line_on_a_waiting_task(self):
        self.ddb.task(status="committed")
        self.refused(self.log("[INFO] [TRAIN-UNQUEUED] x", train_id=""), "no queue")
        self.ddb.trains[f"TRAIN_TASK#{TASK}"] = {"doc": {"S": json.dumps({"state": "queued", "project_id": "enceladus"})}}
        self.ok(self.log("[INFO] [TRAIN-UNQUEUED] x", train_id=""))

    def test_an_unreadable_record_writes_nothing_and_says_try_again(self):
        self.ddb.task(status="committed", commit_sha=COMMIT)
        self.ddb.fail = {"train"}
        for response in (self.move("pr", self.PR), self.log()):
            self.assertEqual((response["statusCode"], code_of(response)), (503, "TRAIN_READ_FAILED"))
        self.assertEqual((self.commits, self.ddb.updates), ([], []))

    def test_the_two_functions_use_one_name(self):
        path = os.path.join(_HERE, "..", "checkout_service", "desk_train.py")
        if os.path.exists(path):  # the engine lands with ENC-TSK-V47
            with open(path, encoding="utf-8") as handle:
                self.assertIn(f'ACTOR = "{tm.train_actor.ACTOR}"', handle.read())


if __name__ == "__main__":
    unittest.main()
