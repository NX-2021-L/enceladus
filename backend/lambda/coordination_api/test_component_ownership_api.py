"""The coordination API with the ownership rules (ENC-TSK-U25-0F, contract sections 4-9).

Handlers run against the real core modules, an in-memory DynamoDB that evaluates the
condition and update expressions they send, and a GitHub answered from a list of
files. No network. Set OWNERSHIP_TEST_DDB=moto (moto installed) to run the same tests
against moto, which also checks the expressions the way the service parses them.
"""

import copy
import hashlib
import importlib.util
import json
import os
import re
import sys
import types
import unittest
from unittest import mock

import boto3

sys.path.insert(0, os.path.dirname(__file__))
_SPEC = importlib.util.spec_from_file_location(
    "coordination_lambda",
    os.path.join(os.path.dirname(__file__), "lambda_function.py"),
)
L = importlib.util.module_from_spec(_SPEC)
assert _SPEC and _SPEC.loader
sys.modules[_SPEC.name] = L
_SPEC.loader.exec_module(L)

import component_ownership as rules  # noqa: E402

API = L._ownership_api
APP, KIT, PRIVATE = "acme/app", "acme/kit", "acme/private"
HUMAN = {"auth_mode": "cognito", "token_use": "id", "aud": "human-client",
         "email": "io@example.com", "sub": "sub-io"}
AGENT = {"auth_mode": "internal-key", "sub": "agent"}
FILES = {
    APP: ["README.md", "tools/a.py", "tools/b.py", "tools/elr/run.py", "tools/elr/sync.py",
          "api/handler.py", "api/util.py", "web/index.ts", "web/app.ts"],
    KIT: ["src/button.ts", "package.json"],
}
KEYS = {L.COMPONENTS_TABLE: ("component_id",), L.PROJECTS_TABLE: ("project_id",),
        L.TRACKER_TABLE: ("project_id", "record_id")}


class _CCF(Exception):
    pass


class _TCE(Exception):
    def __init__(self, reasons):
        super().__init__("Transaction cancelled")
        self.response = {"CancellationReasons": reasons}


class FakeDDB:
    """Enough of the low-level client: typed items, conditions, updates, transactions."""

    exceptions = types.SimpleNamespace(ConditionalCheckFailedException=_CCF, TransactionCanceledException=_TCE)

    def __init__(self):
        self.tables = {name: {} for name in KEYS}

    def _key(self, table, item):
        return tuple(item[k]["S"] for k in KEYS[table])

    def get_item(self, TableName, Key, **_):
        item = self.tables[TableName].get(self._key(TableName, Key))
        return {"Item": copy.deepcopy(item)} if item else {}

    def scan(self, TableName, **_):
        return {"Items": copy.deepcopy(list(self.tables[TableName].values()))}

    def query(self, TableName, ExpressionAttributeValues, **_):
        if ":task" in ExpressionAttributeValues:  # tasks_in_work: id only, one item to a page
            values = {tuple(v.items()) for v in ExpressionAttributeValues.values()}
            items = [i for i in self.tables[TableName].values()
                     if tuple(i["record_type"].items()) in values and tuple(i["status"].items()) in values]
            at = int((_.get("ExclusiveStartKey") or {"at": 0})["at"])
            return {"Items": [{"item_id": i["item_id"]} for i in items[at:at + 1]],
                    **({"LastEvaluatedKey": {"at": at + 1}} if len(items) > at + 1 else {})}
        wanted = ExpressionAttributeValues.get(":pid")
        items = [i for i in self.tables[TableName].values() if wanted and i.get("project_id") == wanted]
        return {"Items": copy.deepcopy(items)}

    @staticmethod
    def _holds(expression, item, names, values):
        tokens = re.findall(r"\(|\)|,|<>|=|:\w+|#?\w+", expression)
        position = [0]

        def take():
            position[0] += 1
            return tokens[position[0] - 1]

        def name(token):
            return names[token] if token.startswith("#") else token

        def term():
            token = take()
            if token == "(":
                result = expr()
                assert take() == ")"
                return result
            if token in ("attribute_exists", "attribute_not_exists", "attribute_type"):
                assert take() == "("
                attribute = name(take())
                if token == "attribute_type":
                    assert take() == ","
                    kind = values[take()]["S"]
                    assert take() == ")"
                    return item is not None and kind in item.get(attribute, {})
                assert take() == ")"
                exists = item is not None and attribute in item
                return exists if token == "attribute_exists" else not exists
            attribute, operator, value = name(token), take(), values[take()]
            current = None if item is None else item.get(attribute)
            return current == value if operator == "=" else current is not None and current != value

        def expr():
            result = term()
            while position[0] < len(tokens) and tokens[position[0]] == "AND":
                take()
                result = term() and result
            return result

        out = expr()
        assert position[0] == len(tokens), expression
        return out

    @staticmethod
    def _used(op):
        """The service refuses a name or value no expression uses, and one that is used
        but not given."""
        text = " ".join(op.get(k, "") for k in ("ConditionExpression", "UpdateExpression"))
        for field in ("ExpressionAttributeNames", "ExpressionAttributeValues"):
            prefix = "#" if field.endswith("Names") else ":"
            given = set(op.get(field) or {})
            used = set(re.findall(rf"{prefix}\w+", text))
            assert given == used, (field, sorted(given ^ used), text)

    def _check(self, op, key):
        self._used(op)
        current = self.tables[op["TableName"]].get(key)
        expression = op.get("ConditionExpression")
        return not expression or self._holds(
            expression, current, op.get("ExpressionAttributeNames") or {},
            op.get("ExpressionAttributeValues") or {})

    def _apply(self, kind, op, key):
        table = self.tables[op["TableName"]]
        if kind == "Put":
            table[key] = copy.deepcopy(op["Item"])
            return None
        if kind == "Delete":
            table.pop(key, None)
            return None
        names, values = op.get("ExpressionAttributeNames") or {}, op.get("ExpressionAttributeValues") or {}
        item = table.setdefault(key, copy.deepcopy(op["Key"]))
        match = re.fullmatch(r"SET\s+(.*?)(?:\s+REMOVE\s+(.*))?", op["UpdateExpression"].strip(), re.S)
        for clause in match.group(1).split(","):
            left, right = (part.strip() for part in clause.split("=", 1))
            left = names.get(left, left)
            if "+" in right:
                a, b = (part.strip() for part in right.split("+"))
                item[left] = {"N": str(int(item[names.get(a, a)]["N"]) + int(values[b]["N"]))}
            else:
                item[left] = copy.deepcopy(values[right])
        for name_ in (match.group(2) or "").split(","):
            item.pop(names.get(name_.strip(), name_.strip()), None)
        return copy.deepcopy(item)

    def _single(self, kind, op):
        key = self._key(op["TableName"], op.get("Item") or op["Key"])
        if not self._check(op, key):
            raise _CCF()
        return self._apply(kind, op, key)

    def put_item(self, **op):
        self._single("Put", op)
        return {}

    def update_item(self, **op):
        return {"Attributes": self._single("Update", op)}

    def delete_item(self, **op):
        self._single("Delete", op)
        return {}

    def transact_write_items(self, TransactItems):
        assert len(TransactItems) <= 100
        ops = [(kind, op, self._key(op["TableName"], op.get("Item") or op["Key"]))
               for entry in TransactItems for kind, op in entry.items()]
        assert len({(op["TableName"], key) for _, op, key in ops}) == len(ops), "two operations on one item"
        failed = [not self._check(op, key) for _, op, key in ops]
        if any(failed):
            raise _TCE([{"Code": "ConditionalCheckFailed" if f else "None"} for f in failed])
        for kind, op, key in ops:
            self._apply(kind, op, key)
        return {}


class FakeGitHub:
    def __init__(self):
        self.files = {repo: list(paths) for repo, paths in FILES.items()}
        self.commits = {}
        self.down = set()
        self.calls = []

    def transport_for(self, host, repo):
        def transport(path):
            self.calls.append((repo, path))
            if repo in self.down:
                return 502, {}
            if "/commits/" in path:
                ref = path.split("/commits/")[1]
                if ref in self.commits:
                    sha = ref
                else:
                    paths = tuple(self.files[repo])
                    sha = hashlib.sha1(json.dumps([repo, paths]).encode()).hexdigest()
                    self.commits[sha] = paths
                return 200, {"sha": sha, "commit": {"tree": {"sha": sha}}}
            sha = path.split("/git/trees/")[1].split("?")[0]
            return 200, {"truncated": False, "tree": [{"path": p, "type": "blob"} for p in self.commits[sha]]}

        return transport


def _moto_client(test):
    from moto import mock_aws

    env = mock.patch.dict(os.environ, {}, clear=False)
    env.start()
    test.addCleanup(env.stop)
    for name in ("AWS_ENDPOINT_URL", "HTTPS_PROXY", "HTTP_PROXY"):
        os.environ.pop(name, None)
    started = mock_aws()
    started.start()
    test.addCleanup(started.stop)
    client = boto3.client("dynamodb", region_name="us-west-2")
    for table, keys in KEYS.items():
        attributes = [{"AttributeName": k, "AttributeType": "S"} for k in keys]
        extra = {}
        if table == L.COMPONENTS_TABLE:
            attributes += [{"AttributeName": a, "AttributeType": "S"} for a in ("project_id", "component_name")]
            extra["GlobalSecondaryIndexes"] = [{
                "IndexName": "project-name-index",
                "KeySchema": [{"AttributeName": "project_id", "KeyType": "HASH"},
                              {"AttributeName": "component_name", "KeyType": "RANGE"}],
                "Projection": {"ProjectionType": "ALL"},
            }]
        client.create_table(
            TableName=table, AttributeDefinitions=attributes, BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": k, "KeyType": "HASH" if i == 0 else "RANGE"} for i, k in enumerate(keys)],
            **extra,
        )
    return client


def component(cid, claims=None, **over):
    row = {
        "component_id": cid, "component_name": cid, "project_id": "enceladus", "category": "lambda",
        "transition_type": "code", "required_transition_type": "code", "status": "active",
        "lifecycle_status": "production", "component_class": "physical",
        "component_address_class": "aws_arn",
        "component_address": f"arn:aws:lambda:us-west-2:000000000000:function:{cid}",
        "component_repo_dir": f"rows/{cid}",
    }
    if claims is not None:
        row["ownership_claims"] = claims
    row.update(over)
    return row


def proposal_body(cid, claims, **over):
    body = {
        "suggested_component_id": cid, "display_name": cid, "project_id": "enceladus",
        "requested_minimum_transition_type": "code",
        "component_address": f"arn:aws:lambda:us-west-2:000000000000:function:{cid}",
        "component_repo_dir": f"rows/{cid}", "component_address_class": "aws_arn",
        "component_class": "physical", "proposing_agent_session_id": "ENC-SES-X",
        "ownership_claims": claims,
    }
    body.update(over)
    return body


def create_change(cid, claims, **over):
    change = proposal_body(cid, claims, **over)
    for key in ("suggested_component_id", "proposing_agent_session_id"):
        change.pop(key)
    return {**change, "action": "create", "component_id": cid}


def claims_of(*patterns, repo=APP):
    return [f"{repo}:{p}" for p in patterns]


def event(body=None, if_match=None, params=None):
    headers = {"If-Match": str(if_match)} if if_match is not None else {}
    return {"body": json.dumps(body or {}), "headers": headers, "queryStringParameters": params}


def body_of(resp):
    return json.loads(resp["body"])


def code_of(resp):
    body = body_of(resp)
    return body.get("code") or (body.get("error_envelope") or {}).get("code")


class Base(unittest.TestCase):
    def setUp(self):
        self.ddb = _moto_client(self) if os.environ.get("OWNERSHIP_TEST_DDB") == "moto" else FakeDDB()
        self.github = FakeGitHub()
        self.transactions = []
        self.before_transaction = []
        real = self.ddb.transact_write_items

        def transact(**kwargs):
            while self.before_transaction:
                self.before_transaction.pop(0)()
            self.transactions.append(kwargs["TransactItems"])
            return real(**kwargs)

        self.ddb.transact_write_items = transact
        send = API.transact

        def registry_only(host, build):
            # tools/test_write_kind_stamp_guard_s47_0b.py allowlists API.transact on this promise.
            def checked():
                items, tags, result = build()
                tables = {op["TableName"] for entry in items for op in entry.values()}
                self.assertLessEqual(tables, {L.COMPONENTS_TABLE})
                return items, tags, result
            return send(host, checked)

        for patcher in (
            mock.patch.object(API, "transact", registry_only),
            mock.patch.object(L, "_get_ddb", return_value=self.ddb),
            mock.patch.object(L, "ENABLE_COMPONENT_PROPOSAL", True),
            mock.patch.object(L, "_load_escalation_approver_allowlist", return_value={HUMAN["email"]}),
            mock.patch.object(L, "_escalation_human_client_ids", return_value={"human-client"}),
            mock.patch.object(L, "_publish_component_lifecycle_event"),
            mock.patch.object(L, "_publish_component_proposed_event"),
            mock.patch.object(L.notify_v2, "handle_component_proposal_push"),
            mock.patch.object(API, "transport_for", self.github.transport_for),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.put(L.PROJECTS_TABLE, {"project_id": "enceladus", "code_repos": [
            {"repo": APP, "read_class": "readable", "write": True, "default_ref": "v4/main"},
            {"repo": KIT, "read_class": "readable", "write": True},
            {"repo": PRIVATE, "read_class": "excluded", "write": False},
        ]})

    # -- storage helpers
    def put(self, table, row):
        self.ddb.put_item(TableName=table, Item=L._py_to_ddb(row))

    def row(self, key):
        item = self.ddb.get_item(TableName=L.COMPONENTS_TABLE, Key={"component_id": {"S": key}}).get("Item")
        return L._ddb_to_py(item) if item else None

    def rows(self):
        return [L._ddb_to_py(i) for i in self.ddb.scan(TableName=L.COMPONENTS_TABLE)["Items"]]

    def seed(self, *components):
        for row in components:
            self.put(L.COMPONENTS_TABLE, row)

    def manifest(self, repo=APP):
        row = self.row(rules.manifest_key(repo))
        return {c["claim"]: c["component_id"] for c in row["claims"]} if row else None

    # -- calls
    def patch(self, cid, body, claims=HUMAN):
        return L._handle_components_update(cid, event(body), claims)

    def propose(self, body):
        return L._handle_components_propose(event(body), AGENT)

    def proposed(self, body):
        resp = self.propose(body)
        self.assertEqual(resp["statusCode"], 201, resp["body"])
        return body_of(resp)["proposal_ref"]

    def approve(self, ref, body=None, version=1):
        return L._handle_components_approve(ref, event(body, version), HUMAN)

    def read(self, **params):
        return L._handle_components_list(event(params=params))

    def view(self, ref):
        return body_of(L._handle_components_get(ref))["proposal"]

    def manifest_body(self, changes, **over):
        body = {"proposal_type": "manifest", "repo": APP, "project_id": "enceladus",
                "display_name": "app manifest", "description": "d",
                "proposing_agent_session_id": "ENC-SES-X", "changes": changes}
        body.update(over)
        return body


class WriteTests(Base):
    def test_a_write_making_two_claims_match_one_file_is_refused_with_no_transaction(self):
        """AT-2."""
        self.seed(component("comp-tools", claims_of("tools/**")),
                  component("comp-web", claims_of("web/**")))
        for claim, expected in (("tools/a.py", "CLAIM_OVERLAP"), ("tools/elr/**", "CLAIM_OVERLAP"),
                                ("tools/*", "CLAIM_OVERLAP"), ("**", "CLAIM_SELF_OVERLAP")):
            with self.subTest(claim=claim):
                resp = self.patch("comp-web", {"ownership_claims": claims_of("web/**", claim)})
                self.assertEqual(code_of(resp), expected, resp["body"])
                self.assertIn(resp["statusCode"], (409, 422))
        problem = body_of(self.patch("comp-web", {"ownership_claims": claims_of("tools/a.py")}))["problems"][0]
        self.assertEqual(problem["conflicts_with"], {"component_id": "comp-tools", "claim": f"{APP}:tools/**"})
        create = L._handle_components_create(event({
            **proposal_body("comp-new", claims_of("tools/b.py")), "component_name": "New", "category": "lambda",
            "required_transition_type": "code"}), HUMAN)
        self.assertEqual((create["statusCode"], code_of(create)), (409, "CLAIM_OVERLAP"), create["body"])
        self.assertEqual(self.transactions, [])
        self.assertIsNone(self.row("comp-new"))
        self.assertEqual(self.row("comp-web")["ownership_claims"], claims_of("web/**"))

    def test_patch_writes_the_row_and_the_manifest_together(self):
        self.seed(component("comp-api"), component("comp-tools", claims_of("tools/**")))
        resp = self.patch("comp-api", {"ownership_claims": [f"ACME/App:api/**"]})
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        self.assertEqual(self.row("comp-api")["ownership_claims"], claims_of("api/**"))  # registry spelling
        self.assertEqual(self.row("comp-api")["ownership_claims_updated_by"], HUMAN["email"])
        self.assertEqual(self.manifest(), {f"{APP}:api/**": "comp-api", f"{APP}:tools/**": "comp-tools"})
        self.assertEqual(len(self.transactions), 1)
        self.assertEqual(len(self.transactions[0]), 2)

    def test_create_with_claims_is_one_transaction(self):
        resp = L._handle_components_create(event({
            **proposal_body("comp-api", claims_of("api/**")), "component_id": "comp-api",
            "component_name": "Api", "category": "lambda", "required_transition_type": "code"}), HUMAN)
        self.assertEqual(resp["statusCode"], 201, resp["body"])
        self.assertEqual(self.manifest(), {f"{APP}:api/**": "comp-api"})
        self.assertEqual(body_of(resp)["warnings"][0]["code"], "REPO_DIR_UNCLAIMED")

    def test_each_claim_problem_is_refused_and_changes_nothing(self):
        self.seed(component("comp-api"))
        cases = {
            "CLAIM_SYNTAX": (400, ["acme/app:api/*.py"]),
            "CLAIM_REPO_UNKNOWN": (422, ["acme/other:api/**"]),
            "CLAIM_SELF_OVERLAP": (422, claims_of("api/**", "api/util.py")),
            "CLAIM_PATH_NOT_FOUND": (422, claims_of("nothing/**")),
            "CLAIMS_REQUIRED": (422, []),
        }
        self.patch("comp-api", {"ownership_claims": claims_of("api/**")})
        sent = len(self.transactions)
        for code, (status, claims) in cases.items():
            with self.subTest(code=code):
                resp = self.patch("comp-api", {"ownership_claims": claims})
                self.assertEqual((resp["statusCode"], code_of(resp)), (status, code), resp["body"])
        self.assertEqual(len(self.transactions), sent)
        self.assertEqual(self.row("comp-api")["ownership_claims"], claims_of("api/**"))

    def test_an_unreadable_repository_refuses_the_write(self):
        self.seed(component("comp-api"))
        self.github.down.add(APP)
        resp = self.patch("comp-api", {"ownership_claims": claims_of("api/**")})
        self.assertEqual((resp["statusCode"], code_of(resp)), (503, "OWNERSHIP_TREE_UNAVAILABLE"))
        self.assertEqual(self.transactions, [])
        self.assertNotIn("ownership_claims", self.row("comp-api"))

    def test_an_excluded_repository_is_never_read(self):
        self.seed(component("comp-api"))
        resp = self.patch("comp-api", {"ownership_claims": [f"{PRIVATE}:src/**"]})
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        self.assertEqual(body_of(resp)["warnings"][0]["code"], "EXISTENCE_NOT_CHECKED")
        self.assertEqual(self.github.calls, [])

    def test_a_legacy_row_edits_as_before(self):
        self.seed(component("comp-old"))
        for body in ({"description": "new words"}, {"required_transition_type": "code"},
                     {"status": "deprecated"}, {"component_repo_dir": "rows/elsewhere"}):
            with self.subTest(body=body):
                resp = self.patch("comp-old", body)
                self.assertEqual(resp["statusCode"], 200, resp["body"])
        self.assertEqual(self.transactions, [])
        self.assertEqual(self.github.calls, [])

    def test_a_row_changed_between_read_and_write_is_not_overwritten(self):
        self.seed(component("comp-old"))
        real = self.ddb.update_item

        def racing(**kwargs):
            self.seed(component("comp-old", component_class="external"))
            return real(**kwargs)

        with mock.patch.object(self.ddb, "update_item", racing):
            resp = self.patch("comp-old", {"required_transition_type": "external_deploy"})
        self.assertEqual((resp["statusCode"], code_of(resp)), (409, "OWNERSHIP_CHANGED"), resp["body"])
        self.assertEqual(self.row("comp-old")["required_transition_type"], "code")

    def test_a_row_changed_during_approve_revert_or_delete_answers_changed_not_missing(self):
        delete = self.ddb.delete_item
        reason = {"reverted_reason": "no longer wanted"}
        calls = {
            "approve": ("update_item", lambda cid: L._handle_components_approve(cid, event({}), HUMAN)),
            "revert": ("update_item", lambda cid: L._handle_components_revert(cid, event(reason), HUMAN)),
            "delete": ("delete_item", lambda cid: L._handle_components_delete(cid, event(), HUMAN)),
        }
        other, archived = {"status": "deprecated"}, {"lifecycle_status": "archived"}
        for name, change, expected in (
            ("approve", other, 409), ("approve", None, 404),
            ("revert", other, 409), ("revert", None, 404), ("revert", archived, 404),
            ("delete", other, 409), ("delete", None, 404),
        ):
            with self.subTest(call=name, change=change):
                write, call = calls[name]
                cid = f"comp-{name}"
                before = component(  # documentation: the one type that may hold no claim
                    cid, project_id=name, required_transition_type="documentation", transition_type="documentation",
                    component_class="meta", component_address_class="meta", component_address=f"meta:{cid}",
                    lifecycle_status="proposed" if name == "approve" else "production",
                )
                left = {**before, **change} if change else None
                self.seed(before)
                real = getattr(self.ddb, write)

                def racing(**kwargs):
                    if left:
                        self.seed(left)
                    else:
                        delete(TableName=L.COMPONENTS_TABLE, Key={"component_id": {"S": cid}})
                    return real(**kwargs)

                with mock.patch.object(self.ddb, write, racing):
                    resp = call(cid)
                self.assertEqual(resp["statusCode"], expected, resp["body"])
                if expected == 409:
                    self.assertEqual(code_of(resp), "OWNERSHIP_CHANGED")
                self.assertEqual(self.row(cid), left)

    def test_nested_directories_are_allowed_only_between_rows_with_claims(self):
        self.seed(component("comp-elr", claims_of("tools/elr/**"), component_repo_dir="tools/elr"),
                  component("comp-loose", component_repo_dir="rows/loose"),
                  component("comp-old", component_repo_dir="web"))
        resp = self.patch("comp-loose", {"ownership_claims": claims_of("tools/*"), "component_repo_dir": "tools"})
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        resp = self.patch("comp-loose", {"component_repo_dir": "web/sub"})  # comp-old has no claim
        self.assertEqual(resp["statusCode"], 409, resp["body"])

    def test_revert_and_delete_release_claims(self):
        self.seed(component("comp-api"), component("comp-web"))
        self.patch("comp-api", {"ownership_claims": claims_of("api/**")})
        self.patch("comp-web", {"ownership_claims": claims_of("web/**")})
        resp = L._handle_components_revert("comp-api", event({"reverted_reason": "no longer wanted"}), HUMAN)
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        self.assertEqual(body_of(resp)["component"]["lifecycle_status"], "archived")
        self.assertEqual(self.manifest(), {f"{APP}:web/**": "comp-web"})
        resp = L._handle_components_delete("comp-web", event(), HUMAN)
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        self.assertIsNone(self.row("comp-web"))
        self.assertEqual(self.manifest(), {})

    def test_deprecate_and_restore_keep_claims(self):
        self.seed(component("comp-api"))
        self.patch("comp-api", {"ownership_claims": claims_of("api/**")})
        sent = len(self.transactions)
        self.assertEqual(L._handle_components_deprecate("comp-api", event(), HUMAN)["statusCode"], 200)
        self.assertEqual(L._handle_components_restore("comp-api", event(), HUMAN)["statusCode"], 200)
        self.assertEqual(self.manifest(), {f"{APP}:api/**": "comp-api"})
        self.assertEqual(len(self.transactions), sent)

    def test_advance_cannot_mint_a_code_component_without_claims(self):
        self.seed(component("comp-old", lifecycle_status="proposed"))
        resp = L._handle_components_advance("comp-old", event({"target_status": "approved"}), HUMAN)
        self.assertEqual((resp["statusCode"], code_of(resp)), (422, "CLAIMS_REQUIRED"), resp["body"])
        self.assertEqual(self.row("comp-old")["lifecycle_status"], "proposed")

    def test_approving_a_proposed_row_needs_claims_and_writes_the_manifest(self):
        self.seed(component("comp-old", lifecycle_status="proposed"))
        resp = self.approve("comp-old", version=None)
        self.assertEqual((resp["statusCode"], code_of(resp)), (422, "CLAIMS_REQUIRED"), resp["body"])
        resp = self.approve("comp-old", {"ownership_claims": claims_of("api/**")}, version=None)
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        self.assertEqual(self.row("comp-old")["lifecycle_status"], "approved")
        self.assertEqual(self.manifest(), {f"{APP}:api/**": "comp-old"})


class LegacyRuleTests(Base):
    """Contract section 13.1, through the routes that reach the validator."""

    def docs(self, cid, **over):
        return component(cid, required_transition_type="documentation", transition_type="documentation",
                         component_class="meta", component_address_class="meta",
                         component_address=f"meta:{cid}", **over)

    def test_a_type_change_out_of_documentation_needs_a_claim(self):
        self.seed(self.docs("comp-docs"))
        resp = self.patch("comp-docs", {"required_transition_type": "code"})
        self.assertEqual((resp["statusCode"], code_of(resp)), (422, "CLAIMS_REQUIRED"), resp["body"])
        self.assertEqual(self.row("comp-docs")["required_transition_type"], "documentation")

    def test_the_checkout_service_type_write_on_a_claimless_code_row_still_passes(self):
        self.seed(component("comp-old", required_transition_type="lambda_deploy", transition_type="lambda_deploy"))
        request = event({"required_transition_type": "code", "transition_type": "code",
                         "assistant_reason": "checkout"})
        request["headers"] = {"x-checkout-assistant-key": "assistant-test-key"}
        with mock.patch.object(L, "CHECKOUT_ASSISTANT_KEY", "assistant-test-key"):
            resp = L._handle_components_update("comp-old", request, AGENT)
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        self.assertEqual(self.row("comp-old")["required_transition_type"], "code")
        self.assertNotIn("ownership_claims", self.row("comp-old"))
        self.assertEqual((self.transactions, self.github.calls), ([], []))

    def test_a_restore_cannot_make_a_second_documentation_component(self):
        self.seed(self.docs("comp-old-docs"))
        self.assertEqual(L._handle_components_deprecate("comp-old-docs", event(), HUMAN)["statusCode"], 200)
        self.seed(self.docs("comp-docs"))
        resp = L._handle_components_restore("comp-old-docs", event(), HUMAN)
        self.assertEqual((resp["statusCode"], code_of(resp)), (409, "DOCUMENTATION_DUPLICATE"), resp["body"])
        self.assertEqual(self.row("comp-old-docs")["lifecycle_status"], "deprecated")


class ProposalTests(Base):
    def test_a_proposal_carries_a_review_and_owns_nothing(self):
        self.seed(component("comp-tools", claims_of("tools/**")))
        ref = self.proposed(proposal_body("comp-api", claims_of("api/**")))
        self.assertIsNone(self.manifest())
        view = self.view(ref)
        self.assertEqual((view["proposal_type"], view["ownership_claims"], view["repo"]),
                         ("component", claims_of("api/**"), APP))
        review = view["review"]
        self.assertEqual((review["files_total"], review["newly_owned_count"], review["released_count"]), (9, 2, 0))
        self.assertEqual(review["newly_owned"], [
            {"component_id": "comp-api", "count": 2, "sample": ["api/handler.py", "api/util.py"]}])
        self.assertEqual((review["conflicts"], review["existence"]), ([], "checked"))
        self.assertEqual(len(review["commit"]), 40)

    def test_a_planned_claim_is_marked_and_counts_from_approval(self):
        """ENC-TSK-U28-0T."""
        body = proposal_body("comp-new", claims_of("new/**", "api/**"))
        resp = self.propose(body)
        self.assertEqual((resp["statusCode"], code_of(resp)), (422, "CLAIM_PATH_NOT_FOUND"), resp["body"])
        body["planned_claims"] = [f"{APP.upper()}:new/**", *claims_of("api/**")]
        ref = self.proposed(body)
        view = self.view(ref)
        self.assertEqual(view["planned_claims"], claims_of("api/**", "new/**"))
        mark = {"component_id": "comp-new", "claim": f"{APP}:new/**"}  # api/** has files: not marked
        self.assertEqual(view["review"]["planned_claims"], [mark])
        self.assertIn(("CLAIM_PLANNED", "comp-new", f"{APP}:new/**"),
                      [(w["code"], w["component_id"], w.get("claim")) for w in view["review"]["warnings"]])
        self.assertEqual(view["review"]["newly_owned_count"], 2)
        self.assertIsNone(self.manifest())
        resp = self.approve(ref)
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        self.assertEqual(self.manifest(), {f"{APP}:new/**": "comp-new", f"{APP}:api/**": "comp-new"})
        self.assertNotIn("planned_claims", self.row("comp-new"))
        owned = rules.owners_of(self.row(rules.manifest_key(APP)), ["new/first.py"])
        self.assertEqual(owned[0]["component_id"], "comp-new", owned)

    def test_a_planned_claim_is_judged_like_any_other(self):
        self.seed(component("comp-tools", claims_of("tools/**")))
        ref = self.proposed(proposal_body("comp-a", claims_of("tools/new/**"), planned_claims=claims_of("tools/new/**")))
        self.assertEqual(self.view(ref)["review"]["conflicts"][0]["conflicts_with"]["component_id"], "comp-tools")
        self.assertEqual(code_of(self.approve(ref)), "CLAIM_OVERLAP")
        for claims, planned, code in (
            (claims_of("new/**"), claims_of("other/**"), "CLAIM_SYNTAX"),  # not one of its claims
            (claims_of("new/x*"), claims_of("new/x*"), "CLAIM_SYNTAX"),
            (["acme/none:new/**"], ["acme/none:new/**"], "CLAIM_REPO_UNKNOWN"),
            (claims_of("new/**", "gone/**"), claims_of("new/**"), "CLAIM_PATH_NOT_FOUND"),
            (claims_of("new/**"), "new/**", "CLAIM_SYNTAX"),
        ):
            with self.subTest(claims=claims, planned=planned):
                resp = self.propose(proposal_body("comp-b", claims, planned_claims=planned))
                self.assertEqual((resp["statusCode"] in (400, 422), code_of(resp)), (True, code), resp["body"])

    def test_an_overlap_is_stored_shown_and_refused_at_approval(self):
        self.seed(component("comp-tools", claims_of("tools/**")))
        ref = self.proposed(proposal_body("comp-elr", claims_of("tools/elr/**")))
        conflict = {"claim": f"{APP}:tools/elr/**", "component_id": "comp-elr",
                    "conflicts_with": {"component_id": "comp-tools", "claim": f"{APP}:tools/**"}}
        self.assertEqual(self.view(ref)["review"]["conflicts"], [conflict])
        listed = body_of(self.read(kind="proposal"))["proposals"]
        self.assertEqual(listed[0]["review"]["conflicts"], [conflict])
        sent = len(self.transactions)
        resp = self.approve(ref)
        self.assertEqual((resp["statusCode"], code_of(resp)), (409, "CLAIM_OVERLAP"), resp["body"])
        self.assertEqual(len(self.transactions), sent)
        self.assertIsNone(self.row("comp-elr"))

    def test_conflicts_are_computed_again_on_read(self):
        ref = self.proposed(proposal_body("comp-api", claims_of("api/**")))
        self.assertEqual(self.view(ref)["review"]["conflicts"], [])
        self.seed(component("comp-util"))
        self.patch("comp-util", {"ownership_claims": claims_of("api/util.py")})
        self.assertEqual(self.view(ref)["review"]["conflicts"][0]["conflicts_with"]["component_id"], "comp-util")

    def test_a_refusal_names_what_the_caller_sent_never_the_proposal_ref(self):
        for label, over, name in (
            ("suggested id", {}, "comp-api"),
            ("display name only", {"suggested_component_id": "", "display_name": "Api service"}, "Api service"),
        ):
            with self.subTest(label):
                resp = self.propose(proposal_body("comp-api", [], **over))
                self.assertEqual(code_of(resp), "CLAIMS_REQUIRED", resp["body"])
                problem = body_of(resp)["problems"][0]
                self.assertEqual((problem["component_id"], problem["message"]),
                                 (name, f"{name} is a code component and needs at least one claim"))
                self.assertNotIn("cprop-", resp["body"])
        resp = self.propose(proposal_body("comp-api", claims_of("api/**", "api/util.py")))
        self.assertEqual(code_of(resp), "CLAIM_SELF_OVERLAP", resp["body"])
        problem = body_of(resp)["problems"][0]
        self.assertEqual((problem["component_id"], problem["conflicts_with"]["component_id"]),
                         ("comp-api", "comp-api"))
        self.assertIn(" of comp-api match the same file", problem["message"])
        self.assertNotIn("cprop-", resp["body"])

    def test_a_stored_warning_names_what_the_caller_sent(self):
        for label, over, name in (
            ("suggested id", {}, "comp-api"),
            ("display name only", {"suggested_component_id": "", "display_name": "Api service"}, "Api service"),
        ):
            with self.subTest(label):
                rows = f"comp-{len(label)}"  # each proposal needs its own address
                ref = self.proposed(proposal_body(rows, claims_of("api/**"),
                                                  **{"suggested_component_id": "comp-api", **over}))
                warning = self.view(ref)["review"]["warnings"][0]
                self.assertEqual((warning["code"], warning["component_id"]), ("REPO_DIR_UNCLAIMED", name))
                self.assertEqual(warning["message"],
                                 f"component_repo_dir 'rows/{rows}' of {name} is covered by none of its claims")

    def test_renaming_leaves_a_quoted_claim_or_path_alone(self):
        ref = "cprop-0123456789"
        message = f"'o/r:{ref}/**' of {ref} overlaps 'o/r:a/{ref}' held by comp-x"
        named = API._named_for_caller([{"message": message, "component_id": ref}], ref, "comp-new")[0]
        self.assertEqual(named["message"], f"'o/r:{ref}/**' of comp-new overlaps 'o/r:a/{ref}' held by comp-x")

    def test_a_code_proposal_without_claims_is_refused(self):
        resp = self.propose(proposal_body("comp-api", []))
        self.assertEqual((resp["statusCode"], code_of(resp)), (422, "CLAIMS_REQUIRED"), resp["body"])
        self.assertEqual(self.transactions, [])

    def test_a_proposal_from_before_s1_needs_claims_in_the_approval_body(self):
        ref = "cprop-0123456789"
        self.seed({
            "component_id": ref, "record_kind": "proposal", "proposal_status": "pending", "version": 1,
            "lifecycle_status": "proposed", "component_name": "Old", "project_id": "enceladus",
            "suggested_component_id": "comp-api", "requested_minimum_transition_type": "code",
            "component_address": "arn:aws:lambda:us-west-2:000000000000:function:comp-api",
            "component_repo_dir": "api", "component_address_class": "aws_arn", "component_class": "physical",
        })
        view = self.view(ref)
        self.assertEqual((view["proposal_type"], view["ownership_claims"], view["review"]), ("component", [], None))
        resp = self.approve(ref)
        self.assertEqual((resp["statusCode"], code_of(resp)), (422, "CLAIMS_REQUIRED"), resp["body"])
        resp = self.approve(ref, {"ownership_claims": claims_of("api/**")})
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        self.assertEqual(self.row("comp-api")["ownership_claims"], claims_of("api/**"))
        self.assertEqual(self.manifest(), {f"{APP}:api/**": "comp-api"})
        self.assertEqual(self.row(ref)["proposal_status"], "approved")

    def _two_pending(self, second_claims):
        first = self.proposed(proposal_body("comp-api", claims_of("api/**")))
        second = self.proposed(proposal_body("comp-two", second_claims))
        self.transactions.clear()
        results = []
        self.before_transaction.append(lambda: results.append(self.approve(second)))
        results.append(self.approve(first))
        return first, second, results

    def _second_is_refused(self):
        first, second, (won, lost) = self._two_pending(claims_of("api/util.py"))
        self.assertEqual(won["statusCode"], 200, won["body"])
        self.assertEqual((lost["statusCode"], code_of(lost)), (409, "CLAIM_OVERLAP"), lost["body"])
        self.assertIsNone(self.row("comp-api"))
        self.assertEqual(self.row(first)["proposal_status"], "pending")
        self.assertEqual(self.manifest()[f"{APP}:api/util.py"], "comp-two")
        self.assertNotIn(f"{APP}:api/**", self.manifest())

    def test_two_approvals_at_once_with_no_manifest_row_yet_refuse_the_second(self):
        """The row does not exist when both read it."""
        self._second_is_refused()

    def test_two_approvals_at_once_on_a_manifest_row_refuse_the_second(self):
        self.seed(component("comp-web"))
        self.patch("comp-web", {"ownership_claims": claims_of("web/**")})
        self._second_is_refused()

    def test_two_approvals_at_once_without_overlap_both_land(self):
        _first, _second, (won, retried) = self._two_pending(claims_of("web/**"))
        self.assertEqual((won["statusCode"], retried["statusCode"]), (200, 200), retried["body"])
        self.assertEqual(self.manifest(), {f"{APP}:api/**": "comp-api", f"{APP}:web/**": "comp-two"})

    def test_two_failed_conditions_answer_ownership_changed_with_nothing_written(self):
        self.seed(component("comp-web"))
        self.patch("comp-web", {"ownership_claims": claims_of("web/**")})
        ref = self.proposed(proposal_body("comp-api", claims_of("api/**")))
        counter = iter(("tools/a.py", "tools/b.py"))

        def interfere():
            row = self.row(rules.manifest_key(APP))
            row["claims"].append({"claim": f"{APP}:{next(counter)}", "component_id": "comp-web"})
            row["manifest_hash"] = rules.manifest_hash(APP, row["claims"], row["companions"])
            self.put(L.COMPONENTS_TABLE, row)

        real = self.ddb.transact_write_items

        def always_late(**kwargs):
            interfere()
            return real(**kwargs)

        with mock.patch.object(self.ddb, "transact_write_items", always_late):
            resp = self.approve(ref)
        self.assertEqual((resp["statusCode"], code_of(resp)), (409, "OWNERSHIP_CHANGED"), resp["body"])
        self.assertIsNone(self.row("comp-api"))
        self.assertEqual(self.row(ref)["proposal_status"], "pending")


class ManifestProposalTests(Base):
    def setUp(self):
        super().setUp()
        self.seed(component("comp-api", component_repo_dir="api"),
                  component("comp-tools", component_repo_dir="tools"),
                  component("comp-multi", [f"{KIT}:src/**"]))

    def changes(self):
        return [
            {"action": "set_claims", "component_id": "comp-api", "ownership_claims": claims_of("api/**")},
            {"action": "set_claims", "component_id": "comp-tools", "ownership_claims": claims_of("tools/*")},
            {"action": "set_claims", "component_id": "comp-multi", "ownership_claims": claims_of("README.md")},
            create_change("comp-elr", claims_of("tools/elr/**"), component_repo_dir="tools/elr"),
            create_change("comp-web", claims_of("web/**"), component_repo_dir="web"),
        ]

    def test_approval_applies_every_change_in_one_transaction(self):
        ref = self.proposed(self.manifest_body(self.changes()))
        view = self.view(ref)
        self.assertEqual((view["proposal_type"], view["repo"], len(view["changes"])), ("manifest", APP, 5))
        review = view["review"]
        self.assertEqual((review["newly_owned_count"], review["unowned_after"], review["files_total"]), (9, 0, 9))
        self.assertEqual({n["component_id"]: n["count"] for n in review["newly_owned"]},
                         {"comp-api": 2, "comp-tools": 2, "comp-multi": 1, "comp-elr": 2, "comp-web": 2})
        self.transactions.clear()
        resp = self.approve(ref)
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        out = body_of(resp)
        self.assertEqual([c["action"] for c in out["components"]],
                         ["set_claims"] * 3 + ["create"] * 2)
        self.assertEqual(len(self.transactions), 1)
        self.assertEqual(len(self.transactions[0]), 7)  # 5 components, the proposal, one manifest
        self.assertEqual(out["manifest_hash"], self.row(rules.manifest_key(APP))["manifest_hash"])
        self.assertEqual(self.row("comp-multi")["ownership_claims"], [f"{APP}:README.md", f"{KIT}:src/**"])
        self.assertEqual(self.row("comp-elr")["lifecycle_status"], "approved")
        self.assertEqual(self.manifest()[f"{APP}:tools/elr/**"], "comp-elr")
        self.assertEqual(self.row(ref)["proposal_status"], "approved")

    def test_planned_claims_of_a_manifest_belong_to_their_own_change(self):
        """ENC-TSK-U28-0T."""
        changes = [
            {"action": "set_claims", "component_id": "comp-api", "ownership_claims": claims_of("api/**", "new/a.py"),
             "planned_claims": claims_of("new/a.py")},
            create_change("comp-web", claims_of("web/**", "web2/**"), component_repo_dir="web",
                          planned_claims=claims_of("web2/**")),
        ]
        ref = self.proposed(self.manifest_body(changes))
        self.assertEqual(self.view(ref)["review"]["planned_claims"], [
            {"component_id": "comp-api", "claim": f"{APP}:new/a.py"},
            {"component_id": "comp-web", "claim": f"{APP}:web2/**"}])
        self.assertEqual(self.view(ref)["changes"][0]["planned_claims"], claims_of("new/a.py"))
        resp = self.approve(ref)
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        self.assertEqual(self.manifest()[f"{APP}:web2/**"], "comp-web")
        self.assertNotIn("planned_claims", self.row("comp-web"))
        # A later write keeps the claim although its folder is still missing.
        self.assertEqual(self.patch("comp-web", {"ownership_claims": claims_of("web2/**")})["statusCode"], 200)
        swapped = [{**changes[0], "ownership_claims": claims_of("api/**", "new2/**"), "planned_claims": []},
                   {"action": "set_claims", "component_id": "comp-tools", "ownership_claims": claims_of("tools/*"),
                    "planned_claims": claims_of("new2/**")}]
        self.assertEqual(code_of(self.propose(self.manifest_body(swapped))), "CLAIM_SYNTAX")
        swapped[1]["planned_claims"] = []
        self.assertEqual(code_of(self.propose(self.manifest_body(swapped))), "CLAIM_PATH_NOT_FOUND")

    def test_claims_before_is_the_live_manifest_for_each_set_claims_component(self):
        """Contract section 13.2."""
        ref = self.proposed(self.manifest_body(self.changes()))
        none = {"comp-api": [], "comp-tools": [], "comp-multi": []}
        self.assertEqual(self.view(ref)["review"]["claims_before"], none)
        self.assertEqual(self.patch("comp-api", {"ownership_claims": claims_of("api/handler.py")})["statusCode"], 200)
        self.assertEqual(self.view(ref)["review"]["claims_before"],
                         {**none, "comp-api": claims_of("api/handler.py")})
        listed = body_of(self.read(kind="proposal"))["proposals"][0]
        self.assertEqual(listed["review"]["claims_before"]["comp-api"], claims_of("api/handler.py"))
        single = self.proposed(proposal_body("comp-one", claims_of("web/**")))
        self.assertEqual(self.view(single)["review"]["claims_before"], {})

    def test_the_list_shows_conflicts_and_an_approval_needs_only_if_match(self):
        """What the review screen relies on: conflicts on each listed proposal, and a
        manifest approval with no body at all."""
        ref = self.proposed(self.manifest_body(self.changes()))
        listed = body_of(self.read(kind="proposal"))["proposals"]
        self.assertEqual([p["review"]["conflicts"] for p in listed], [[]])
        self.seed(component("comp-util"))
        self.patch("comp-util", {"ownership_claims": claims_of("web/app.ts")})
        listed = body_of(self.read(kind="proposal"))["proposals"]
        self.assertEqual(listed[0]["review"]["conflicts"], [
            {"claim": f"{APP}:web/**", "component_id": "comp-web",
             "conflicts_with": {"component_id": "comp-util", "claim": f"{APP}:web/app.ts"}}])
        bare = {"headers": {"If-Match": "1"}}
        self.assertEqual(L._handle_components_approve(ref, bare, HUMAN)["statusCode"], 409)
        self.assertEqual(self.patch("comp-util", {"ownership_claims": claims_of("tools/elr/**")})["statusCode"], 200)
        self.patch("comp-util", {"ownership_claims": [f"{KIT}:package.json"]})
        resp = L._handle_components_approve(ref, bare, HUMAN)
        self.assertEqual(resp["statusCode"], 200, resp["body"])

    def test_approval_is_all_or_nothing(self):
        ref = self.proposed(self.manifest_body(self.changes()))
        before = {r["component_id"]: r for r in self.rows()}

        def unchanged():
            now = {r["component_id"]: r for r in self.rows()}
            self.assertEqual({k: v for k, v in now.items() if k in before}, before)

        self.github.files[APP] = [p for p in self.github.files[APP] if not p.startswith("web/")]
        resp = self.approve(ref)
        self.assertEqual((resp["statusCode"], code_of(resp)), (422, "CLAIM_PATH_NOT_FOUND"), resp["body"])
        unchanged()
        self.github.files[APP] = list(FILES[APP])
        self.seed(component("comp-web", [f"{KIT}:package.json"]))
        resp = self.approve(ref)
        self.assertEqual(resp["statusCode"], 409, resp["body"])
        self.assertEqual(body_of(resp)["reason"], "component_id_taken")
        unchanged()
        self.assertIsNone(self.row(rules.manifest_key(APP)))

    def test_a_component_id_taken_during_the_transaction_writes_nothing(self):
        ref = self.proposed(self.manifest_body(self.changes()))
        self.before_transaction.append(lambda: self.seed(component("comp-elr", [f"{KIT}:package.json"])))
        resp = self.approve(ref)
        self.assertEqual(resp["statusCode"], 409, resp["body"])
        self.assertIsNone(self.row("comp-web"))
        self.assertNotIn("ownership_claims", self.row("comp-api"))
        self.assertEqual(self.row(ref)["proposal_status"], "pending")

    def test_refusals_at_propose(self):
        cases = {
            "overlap inside the proposal": self.changes() + [create_change("comp-x", claims_of("web/app.ts"))],
            "another repository": [{"action": "set_claims", "component_id": "comp-api",
                                    "ownership_claims": [f"{KIT}:src/**"]}],
            "unknown component": [{"action": "set_claims", "component_id": "comp-none",
                                   "ownership_claims": claims_of("api/**")}],
            "id taken": [create_change("comp-api", claims_of("api/**"))],
            "named twice": self.changes()[:1] * 2,
        }
        for label, changes in cases.items():
            with self.subTest(label):
                resp = self.propose(self.manifest_body(changes))
                self.assertGreaterEqual(resp["statusCode"], 400, resp["body"])
                self.assertLess(resp["statusCode"], 500, resp["body"])
        self.assertEqual(self.transactions, [])

    def test_the_96th_change_is_refused_and_95_fit_one_transaction(self):
        self.github.files[APP] = [f"many/{i:03d}/x.py" for i in range(96)]
        changes = [create_change(f"comp-n{i:03d}", claims_of(f"many/{i:03d}/**"),
                                 component_repo_dir=f"many/{i:03d}") for i in range(96)]
        resp = self.propose(self.manifest_body(changes))
        self.assertEqual((resp["statusCode"], code_of(resp)), (422, "MANIFEST_TOO_LARGE"), resp["body"])
        ref = self.proposed(self.manifest_body(changes[:95]))
        self.transactions.clear()
        resp = self.approve(ref)
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        self.assertEqual(len(self.transactions[0]), 97)
        self.assertEqual(len(self.manifest()), 95)

    def test_the_full_file_list_is_paged_and_taken_at_the_proposal_commit(self):
        self.github.files[APP] = [f"many/{i:04d}.py" for i in range(720)] + ["api/handler.py"]
        ref = self.proposed(self.manifest_body([
            create_change("comp-many", claims_of("many/**")),
            {"action": "set_claims", "component_id": "comp-api", "ownership_claims": claims_of("api/**")},
        ]))
        sample = self.view(ref)["review"]["newly_owned"][1]
        self.assertEqual((sample["component_id"], sample["count"], len(sample["sample"])), ("comp-many", 720, 50))
        self.github.files[APP] = []  # a later commit must not change what the review listed
        page = body_of(self.read(kind="ownership", proposal_ref=ref))
        self.assertEqual((page["count"], len(page["files"]), page["next_cursor"]), (721, 500, "500"))
        rest = body_of(self.read(kind="ownership", proposal_ref=ref, cursor="500"))
        self.assertEqual((len(rest["files"]), rest["next_cursor"]), (221, None))
        only = body_of(self.read(kind="ownership", proposal_ref=ref, component_id="comp-api"))
        self.assertEqual(only["files"], [{"path": "api/handler.py", "component_id": "comp-api"}])
        self.assertEqual(self.read(kind="ownership", proposal_ref=ref, cursor="x")["statusCode"], 400)
        self.assertEqual(self.read(kind="ownership", proposal_ref="cprop-ffffffffff")["statusCode"], 404)


class ReadAndCompanionTests(Base):
    def companion(self, body, claims=HUMAN):
        return API.write_companion_list(L._HOST, event(body), claims)

    def setUp(self):
        super().setUp()
        self.seed(component("comp-api"))
        self.patch("comp-api", {"ownership_claims": claims_of("api/**")})

    def test_the_component_list_never_shows_a_manifest_or_companion_row(self):
        self.assertEqual(self.companion({"repo": APP, "entries": [{"path": "README.md", "rule": "r"}],
                                         "expected_version": 0})["statusCode"], 200)
        self.assertEqual(len(self.rows()), 3)
        for params in ({}, {"project_id": "enceladus"}, {"status": "active"}):
            listed = body_of(self.read(**params))["components"]
            self.assertEqual([c["component_id"] for c in listed], ["comp-api"], params)
            self.assertEqual(listed[0]["ownership_claims"], claims_of("api/**"))
        self.assertEqual(body_of(self.read(kind="proposal"))["proposals"], [])
        self.assertEqual([r["component_id"] for r in L._scan_component_registry_claims()], ["comp-api"])

    def test_ownership_reads(self):
        whole = body_of(self.read(kind="ownership", repo="ACME/APP"))
        self.assertEqual((whole["repo"], whole["claims"], whole["companions"]),
                         (APP, [{"claim": f"{APP}:api/**", "component_id": "comp-api"}], []))
        self.assertTrue(whole["manifest_hash"] and whole["compiled_at"])
        owners = body_of(self.read(kind="ownership", repo=APP, paths=json.dumps(["api/x.py", "web/y"])))
        self.assertEqual(owners["owners"], [
            {"path": "api/x.py", "component_id": "comp-api", "claim": f"{APP}:api/**", "companion": False},
            {"path": "web/y", "component_id": None, "claim": None, "companion": False}])
        empty = body_of(self.read(kind="ownership", repo=KIT))
        self.assertEqual((empty["manifest_hash"], empty["claims"], empty["companions"]), (None, [], []))
        for bad in ({}, {"repo": APP, "paths": "api/x.py"}, {"repo": APP, "paths": json.dumps(["a"] * 51)}):
            self.assertEqual(self.read(kind="ownership", **bad)["statusCode"], 400, bad)

    def test_companion_list_write(self):
        entry = [{"path": "README.md", "rule": "the index names every module"}]
        first_hash = self.row(rules.manifest_key(APP))["manifest_hash"]
        self.assertEqual(self.companion({"repo": APP, "entries": entry, "expected_version": 0},
                                        AGENT)["statusCode"], 403)
        self.assertEqual(self.companion({"repo": APP, "entries": entry})["statusCode"], 428)
        resp = self.companion({"repo": APP, "entries": entry, "expected_version": 0})
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        out = body_of(resp)
        self.assertEqual((out["version"], out["entries"][0]["added_by"]), (1, HUMAN["email"]))
        self.assertNotEqual(out["manifest_hash"], first_hash)
        self.assertEqual(self.row(rules.manifest_key(APP))["companions"], ["README.md"])
        self.assertEqual(body_of(self.read(kind="ownership", repo=APP))["companions"], entry)
        stale = self.companion({"repo": APP, "entries": [], "expected_version": 0})
        self.assertEqual(stale["statusCode"], 412, stale["body"])
        bad = self.companion({"repo": APP, "entries": [{"path": "api/*", "rule": "r"}], "expected_version": 1})
        self.assertEqual((bad["statusCode"], code_of(bad)), (400, "CLAIM_SYNTAX"))
        unknown = self.companion({"repo": "acme/other", "entries": entry, "expected_version": 0})
        self.assertEqual(code_of(unknown), "CLAIM_REPO_UNKNOWN")

    def test_the_companion_route_is_not_taken_for_a_component_id(self):
        request = {
            "requestContext": {"http": {"method": "PATCH"}},
            "rawPath": "/api/v1/coordination/components/companion-list",
            "body": json.dumps({"repo": APP, "entries": [], "expected_version": 0}), "headers": {},
        }
        with mock.patch.object(L, "_authenticate", return_value=(HUMAN, None)):
            resp = L.lambda_handler(request, None)
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        self.assertEqual(body_of(resp)["version"], 0)


if __name__ == "__main__":
    unittest.main()
