"""Tests for graph_plane_deploy.py (ENC-TSK-T84-0M). Run: python3 -m unittest infrastructure/graph-plane/test_graph_plane_deploy.py"""
import importlib.util
import io
import os
import contextlib
import datetime
import json
import pathlib
import types
import unittest
from unittest import mock


def load_template_refusing_duplicate_keys(text):
    """Parse a CloudFormation template; a mapping that repeats a key is an error (PyYAML keeps the last one silently, and so does CloudFormation's
    reading of a hand-merged file: that is how a second GraphFunction block would have made the deploy keep the OLD function)."""
    import yaml

    class Loader(yaml.SafeLoader):
        pass

    def mapping(loader, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            key = loader.construct_object(key_node, deep=True)
            if key in seen:
                raise ValueError(f"duplicate key {key!r} at line {key_node.start_mark.line + 1}")
            seen.add(key)
        return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)

    Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)
    Loader.add_multi_constructor("!", lambda loader, suffix, node: (
        loader.construct_scalar(node) if isinstance(node, yaml.ScalarNode)
        else loader.construct_sequence(node, deep=True) if isinstance(node, yaml.SequenceNode)
        else loader.construct_mapping(node, deep=True)))
    return yaml.load(text, Loader=Loader)


def graph_function_code(root):
    """The graph function's inline code, taken from the PARSED resource (not by splitting the text)."""
    template = load_template_refusing_duplicate_keys((root / "infrastructure" / "graph-plane" / "graph-function.yaml").read_text())
    return template["Resources"]["GraphFunction"]["Properties"]["Code"]["ZipFile"]

_spec = importlib.util.spec_from_file_location("gpd", pathlib.Path(__file__).with_name("graph_plane_deploy.py"))
gpd = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gpd)

SHA = "a" * 64
IMG = "sha256:" + "b" * 64
LAYER = "arn:aws:lambda:us-west-2:123456789012:layer:io-kit-graph:5"


def ns(**kw):
    base = dict(part="network", plane="gamma", cost_pr="", engine_image_tag="", image_sha256="", expected_image_id="",
                release_tag="", image_source="release", image_digest="", asset_name="", layer_arn="", caller_roles="", host_endpoint="", ami_id="", alarm_topic_arn="")
    base.update(kw)
    return types.SimpleNamespace(**base)


def run(fn, a):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        rc = fn(a)
    return rc, out.getvalue()


class ValidateTests(unittest.TestCase):
    def test_billed_parts_need_a_cost_pr(self):
        self.assertEqual(run(gpd.validate, ns(part="network"))[0], 1)
        self.assertEqual(run(gpd.validate, ns(part="network", cost_pr="1994"))[0], 0)

    def test_latest_and_old_tags_refused(self):
        for tag in ("latest", "6.0.2", "v5.9.0", "6.0", ""):
            a = ns(part="image", cost_pr="1", engine_image_tag=tag, image_sha256=SHA, release_tag="r", asset_name="x.tar.gz")
            self.assertEqual(run(gpd.validate, a)[0], 1, tag)
        for tag in ("6.0.3", "v6.0.3", "6.1.0", "7.0.0"):
            a = ns(part="image", engine_image_tag=tag, image_sha256=SHA, release_tag="r", asset_name="x.tar.gz")
            self.assertEqual(run(gpd.validate, a)[0], 0, tag)

    def test_host_with_both_image_values_empty_reads_them_from_the_pointer(self):
        a = ns(part="host", cost_pr="1", engine_image_tag="6.0.3", asset_name="e.tar.gz")
        self.assertEqual(run(gpd.validate, a)[0], 0)

    def test_host_with_only_one_image_value_is_refused(self):
        for kw in (dict(image_sha256=SHA), dict(expected_image_id=IMG)):
            a = ns(part="host", cost_pr="1", engine_image_tag="6.0.3", asset_name="e.tar.gz", **kw)
            self.assertNotEqual(run(gpd.validate, a)[0], 0, kw)

    def test_host_with_both_values_still_validates_them(self):
        a = ns(part="host", cost_pr="1", engine_image_tag="6.0.3", asset_name="e.tar.gz", image_sha256="zz", expected_image_id=IMG)
        self.assertNotEqual(run(gpd.validate, a)[0], 0)

    def test_the_image_part_writes_the_pointer_and_the_plan_job_reads_it(self):
        import pathlib
        wf = (pathlib.Path(__file__).resolve().parents[2] / ".github" / "workflows" / "graph-plane-deploy.yml").read_text()
        self.assertIn('"s3://${bucket}/image/latest.json"', wf)
        self.assertIn("Read the image values from the pointer object", wf)
        self.assertIn("inputs.image_sha256 == '' && inputs.expected_image_id == ''", wf)

    def test_function_wants_names_not_arns(self):
        ok = ns(part="function", layer_arn=LAYER, caller_roles="a-role,b-role")
        self.assertEqual(run(gpd.validate, ok)[0], 0)
        self.assertEqual(run(gpd.validate, ns(part="function", layer_arn=LAYER, caller_roles="arn:aws:iam::1:role/x"))[0], 1)
        self.assertEqual(run(gpd.validate, ns(part="function", layer_arn=LAYER, caller_roles=",".join("r%d" % i for i in range(7))))[0], 1)
        self.assertEqual(run(gpd.validate, ns(part="function", layer_arn="latest", caller_roles="a"))[0], 1)


class PublicSourceTests(unittest.TestCase):
    def test_public_image_needs_a_pinned_digest_not_a_sha(self):
        base = dict(part="image", cost_pr="", engine_image_tag="v6.0.3", asset_name="x.tar.gz", image_source="public")
        self.assertEqual(run(gpd.validate, ns(**base, image_digest=IMG))[0], 0)
        self.assertEqual(run(gpd.validate, ns(**base, image_digest="latest"))[0], 1)
        self.assertEqual(run(gpd.validate, ns(**base))[0], 1)

    def test_release_source_still_needs_sha_and_release(self):
        self.assertEqual(run(gpd.validate, ns(part="image", engine_image_tag="6.0.3", asset_name="x.tar.gz"))[0], 1)


class LabelStateTests(unittest.TestCase):
    def ev(self, kind, name="cost-approved", actor="Bot"):
        return {"event": kind, "label": {"name": name}, "actor": {"type": actor, "login": "x"}, "created_at": "t"}

    def test_present_label_counts_whoever_applied_it(self):
        self.assertIsNotNone(gpd.label_state([self.ev("labeled", actor="Bot")]))
        self.assertIsNotNone(gpd.label_state([self.ev("labeled", actor="User")]))

    def test_removed_or_other_label_does_not_count(self):
        self.assertIsNone(gpd.label_state([]))
        self.assertIsNone(gpd.label_state([self.ev("labeled"), self.ev("unlabeled")]))
        self.assertIsNone(gpd.label_state([self.ev("labeled", name="other")]))
        self.assertIsNotNone(gpd.label_state([self.ev("labeled"), self.ev("unlabeled"), self.ev("labeled")]))


class PlaneLabelTests(unittest.TestCase):
    def ev(self, name):
        return {"event": "labeled", "label": {"name": name}, "actor": {"type": "Bot", "login": "x"}, "created_at": "t"}

    def test_required_label_per_plane(self):
        self.assertEqual(gpd.required_label("gamma"), "cost-approved")
        self.assertEqual(gpd.required_label("prod"), "cost-approved-prod")

    def test_gamma_label_does_not_satisfy_production(self):
        events = [self.ev("cost-approved")]
        self.assertIsNotNone(gpd.label_state(events, gpd.required_label("gamma")))
        self.assertIsNone(gpd.label_state(events, gpd.required_label("prod")))

    def test_production_label_is_not_needed_for_gamma(self):
        self.assertIsNotNone(gpd.label_state([self.ev("cost-approved")], gpd.required_label("gamma")))
        self.assertIsNotNone(gpd.label_state([self.ev("cost-approved-prod")], gpd.required_label("prod")))
        self.assertIsNone(gpd.label_state([self.ev("cost-approved-prod")], gpd.required_label("gamma")))


class ParamsTests(unittest.TestCase):
    def test_host_params_have_no_default_slots(self):
        rc, out = run(gpd.params, ns(part="host", engine_image_tag="v6.0.3", image_sha256=SHA, expected_image_id=IMG, asset_name="e.tar.gz"))
        self.assertEqual(rc, 0)
        self.assertIn("Plane=gamma", out)
        self.assertIn("EngineImageTag=v6.0.3", out)
        self.assertIn("ImageTarballKey=image/falkordb-engine-6.0.3-" + SHA[:12] + "-e.tar.gz", out)
        self.assertNotIn("AmiId", out)

    def test_function_params_number_the_roles(self):
        _, out = run(gpd.params, ns(part="function", layer_arn=LAYER, caller_roles="x, y", host_endpoint="h.internal"))
        self.assertIn("CallerRoleName1=x", out)
        self.assertIn("CallerRoleName2=y", out)
        self.assertIn("HostEndpoint=h.internal", out)


def _fake_execute(*a):
    if a[:2] == ("GRAPH.CONFIG", "GET"):
        return [a[2], {"RESULTSET_SIZE": 10000, "TIMEOUT_DEFAULT": 1000}[a[2]]]
    return [["name", "vectorset", "ver", 1], ["name", "graph", "ver", 60003]]


class OpsWorkflowTests(unittest.TestCase):
    """ENC-TSK-T84-1F: the ops workflow is gamma only, gated by the gamma Environment, and writes to a log group the network stack owns."""

    @classmethod
    def setUpClass(cls):
        import pathlib
        root = pathlib.Path(__file__).resolve().parents[2]
        cls.root = root
        # the ops job of graph-plane-deploy.yml (the former graph-plane-ops.yml was removed in ENC-TSK-U35)
        text = (root / ".github" / "workflows" / "graph-plane-deploy.yml").read_text()
        cls.wf = text.split("\n  ops:\n", 1)[1]

    def test_gamma_only_and_v4_main_only(self):
        self.assertIn("environment: gamma", self.wf)
        self.assertNotIn("environment: prod", self.wf)
        self.assertIn('refs/heads/v4/main', self.wf)
        self.assertIn("--plane gamma", self.wf)
        self.assertNotIn("inputs.plane ==", self.wf.split("steps:", 1)[1])

    def test_evidence_goes_through_the_function_and_the_function_logs_what_it_serves(self):
        fn = (self.root / "infrastructure" / "graph-plane" / "graph-function.yaml").read_text()
        self.assertIn("--evidence-sink function", self.wf)
        self.assertNotIn("evidence-log-group", self.wf)
        self.assertIn('GRAPH_EVIDENCE ', fn)
        self.assertIn('[GRAPH-OP]', fn)
        self.assertIn("_MAX_EVIDENCE", fn)
        self.assertIn("bad evidence chunk", fn)

    def test_the_backup_function_gets_the_graph_key_only_where_the_other_two_sites_do(self):
        """ENC-TSK-T85-0J: production and gamma at stage neo4j render the backup function exactly as before (the new key is absent there)."""
        template = load_template_refusing_duplicate_keys((self.root / "infrastructure" / "cloudformation" / "02-compute.yaml").read_text())
        res = template["Resources"]

        def site(name):
            return res[name]["Properties"]["Environment"]["Variables"]["GRAPH_DUAL_WRITE_GRAPH"]

        backup = site("Neo4jBackupFunction")
        for other in ("GraphSyncFunction", "GraphHealthMetricsFunction"):
            self.assertEqual(backup, site(other), other)  # the identical !If [FalkorDBStageOn, !Ref GraphDualWriteGraph, !Ref AWS::NoValue]
        self.assertEqual(backup[0], "FalkorDBStageOn")
        cond = template["Conditions"]["FalkorDBStageOn"]
        # the tags are dropped by the loader: !And [ !Not [ !Equals [ !Ref A, "" ] ], !Not [ !Equals [ !Ref B, "neo4j" ] ] ] reads as
        # [ [ ["A", ""] ], [ ["B", "neo4j"] ] ]: true when every referenced parameter differs from its value
        terms = [(x[0][0], x[0][1]) for x in cond]
        self.assertEqual(terms, [("EnvironmentSuffix", ""), ("GraphEngineStage", "neo4j")])

        def stage_on(suffix, stage):
            vals = {"EnvironmentSuffix": suffix, "GraphEngineStage": stage}
            return all(vals[ref] != value for ref, value in terms)

        self.assertFalse(stage_on("", "neo4j"))            # production now: key absent
        self.assertFalse(stage_on("", "dual-write"))       # production never carries the stage conditions
        self.assertFalse(stage_on("-gamma", "neo4j"))      # gamma at stage neo4j: key absent, the function renders as before
        self.assertTrue(stage_on("-gamma", "dual-write"))  # gamma with dual-write on: key present

    def test_the_second_nightly_rule_and_its_permission_exist_only_while_the_stage_is_not_neo4j(self):
        """ENC-TSK-T85-0J: production and gamma at stage neo4j render no new resource; at dual-write exactly one rule and one permission more."""
        template = load_template_refusing_duplicate_keys((self.root / "infrastructure" / "cloudformation" / "02-compute.yaml").read_text())
        res = template["Resources"]
        rule, perm = res["Neo4jBackupSecondSchedule"], res["Neo4jBackupSecondPermission"]
        self.assertEqual((rule["Condition"], perm["Condition"]), ("FalkorDBStageOn", "FalkorDBStageOn"))
        self.assertEqual(rule["Type"], "AWS::Events::Rule")
        self.assertEqual(perm["Type"], "AWS::Lambda::Permission")
        self.assertEqual(perm["Properties"]["Principal"], "events.amazonaws.com")
        self.assertEqual(perm["Properties"]["SourceArn"], "Neo4jBackupSecondSchedule.Arn")  # exactly this rule, like the existing one
        self.assertEqual(res["Neo4jBackupPermission"]["Properties"]["SourceArn"], "Neo4jBackupSchedule.Arn")
        self.assertEqual(rule["Properties"]["ScheduleExpression"], "cron(20 4 * * ? *)")  # an hour after gamma's 03:20 nightly
        target = rule["Properties"]["Targets"][0]
        self.assertEqual(target["Input"][1:], ['{"source_engine": "neo4j"}', '{"source_engine": "falkordb"}'])
        self.assertEqual(target["Input"][0], "FalkorDBStageIsPrimary")
        self.assertEqual(template["Conditions"]["FalkorDBStageIsPrimary"], ["GraphEngineStage", "falkordb"])
        # the existing rule is unchanged and unconditional
        self.assertNotIn("Condition", res["Neo4jBackupSchedule"])
        self.assertNotIn("Condition", res["Neo4jBackupPermission"])
        # the rule names stay inside the deploy role's events:PutRule pattern rule/enceladus-*
        self.assertTrue(str(rule["Properties"]["Name"][0] if isinstance(rule["Properties"]["Name"], list) else rule["Properties"]["Name"]).startswith("enceladus-"))

    def test_the_template_has_one_graph_function_and_no_repeated_key(self):
        text = (self.root / "infrastructure" / "graph-plane" / "graph-function.yaml").read_text()
        template = load_template_refusing_duplicate_keys(text)  # raises on any repeated key at any level
        self.assertEqual(text.count("\n  GraphFunction:\n"), 1)
        self.assertEqual(text.count("ZipFile:"), 1)
        self.assertIn("GraphFunction", template["Resources"])

    def test_the_loader_refuses_a_repeated_key(self):
        with self.assertRaises(ValueError):
            load_template_refusing_duplicate_keys("Resources:\n  A:\n    Type: X\n  A:\n    Type: Y\n")

    def test_the_parsed_function_is_the_new_one(self):
        code = graph_function_code(self.root)
        self.assertIn("GRAPH-COLD", code)
        for command in ("ensure-vector-indexes", "empty-graph"):
            self.assertIn(command, code)

    def test_the_inline_function_code_fits_the_limits(self):
        # AWS accepts up to 4 MB of inline zip text (the 4096-character limit is gone, ENC-TSK-T87-0E); the template sent as text is limited to
        # 51200 bytes, and 16000 characters of code keeps the whole template far inside that with room for what is added later.
        self.assertLess(len(graph_function_code(self.root)), 16000)
        self.assertLess(len((self.root / "infrastructure" / "graph-plane" / "graph-function.yaml").read_bytes()), 51200)

    def _ns(self, falkordb=None):
        """The function's inline code, executed with stand-ins for boto3 and falkordb (it imports both at module level now)."""
        import sys
        import types

        code = graph_function_code(self.root)
        calls = []
        fake_boto3 = types.ModuleType("boto3")
        fake_boto3.client = lambda name, **kw: calls.append(("client", name)) or types.SimpleNamespace(
            get_object=lambda **k: calls.append(("get_object", k)) or {"Body": io.BytesIO(b"secret\n")})
        fake_falkor = types.ModuleType("falkordb")
        fake_falkor.FalkorDB = falkordb or (lambda **kw: calls.append(("FalkorDB", kw)) or types.SimpleNamespace(
            connection=types.SimpleNamespace(ping=lambda: True, execute_command=_fake_execute)))
        saved = {k: sys.modules.get(k) for k in ("boto3", "falkordb")}
        sys.modules["boto3"], sys.modules["falkordb"] = fake_boto3, fake_falkor
        try:
            ns = {}
            exec(code, ns)
        finally:
            for k, v in saved.items():
                if v is None:
                    sys.modules.pop(k, None)
                else:
                    sys.modules[k] = v
        ns["_calls"] = calls
        return ns

    ENV = {"AUTH_BUCKET": "b", "AUTH_KEY": "k", "GRAPH_HOST": "h", "GRAPH_PORT": "6379"}

    def _handler(self):
        return self._ns()["handler"]

    def test_the_function_command_list_the_script_list_and_the_workflow_list_are_one_list(self):
        import pathlib
        import yaml
        script = pathlib.Path(__file__).with_name("graph_plane_ops.py")
        # loaded by path: CI runs this file with `python -m unittest infrastructure/graph-plane/test_graph_plane_deploy.py` from the repo root
        spec = importlib.util.spec_from_file_location("graph_plane_ops_for_deploy_test", script)
        ops = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ops)
        wf = yaml.safe_load((self.root / ".github" / "workflows" / "graph-plane-deploy.yml").read_text())
        inputs = wf.get(True, wf.get("on"))["workflow_dispatch"]["inputs"]
        function_list = tuple(self._ns()["_COMMANDS"])
        self.assertEqual(function_list, tuple(ops.EVIDENCE_COMMANDS))
        self.assertEqual(set(function_list), set(inputs["command"]["options"]))
        # and the function really accepts each of them (an evidence chunk for each is printed, not refused)
        import contextlib
        h = self._handler()
        for command in ops.EVIDENCE_COMMANDS:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                h({"op": "evidence", "doc": "{}", "seq": 0, "total": 1, "run_id": "a" * 32, "command": command}, None)
            self.assertTrue(buf.getvalue().startswith("GRAPH_EVIDENCE {"), command)
        self.assertTrue(script.exists())

    def test_the_early_comparison_document_goes_through_the_real_evidence_op_and_a_suffixed_run_id_is_refused(self):
        """ENC-TSK-T87-0V: the function's evidence op takes a run id of exactly 32 hex characters. The early document is sent through the REAL
        send_evidence_via_function and the REAL evidence branch of the inline handler; the chunks join to the same JSON; an id with a suffix is refused."""
        script = self.root / "infrastructure" / "graph-plane" / "graph_plane_ops.py"
        spec = importlib.util.spec_from_file_location("graph_plane_ops_evidence_t87_0v", script)
        ops = importlib.util.module_from_spec(spec)
        import sys
        sys.modules[spec.name] = ops
        spec.loader.exec_module(ops)
        h = self._handler()
        out = io.StringIO()

        def invoke(payload):
            with contextlib.redirect_stdout(out):
                return h(payload, None)
        fn = ops.GraphFunction("gamma", "enceladus", invoke=invoke)
        parent = "c" * 32
        big = {"command": "read-compare", "run_id": parent, "passed": True, "statements": [{"id": "R%02d" % i, "digest": "d" * 64, "rows": i} for i in range(4000)]}
        sent = {}

        def real_emit(command, run_id, evidence, log_group, stream=None, sink="stdout", fn=None):
            sent["id"], sent["text"] = run_id, json.dumps(evidence, indent=2, sort_keys=True, default=str)
            ops.send_evidence_via_function(fn, command, run_id, sent["text"])      # the real sender: the same chunking and the same op
        res = ops.early_comparison_emit("read-compare", parent, big, None, "read-compare/" + parent, "function", fn, emitter=real_emit)
        self.assertEqual(res["ok"], True, res)
        self.assertRegex(res["run_id"], r"^[0-9a-f]{32}$")
        lines = [json.loads(x[len("GRAPH_EVIDENCE "):]) for x in out.getvalue().splitlines() if x.startswith("GRAPH_EVIDENCE ")]
        self.assertGreater(len(lines), 1)                                              # more than one chunk: the joining is really tested
        self.assertEqual({x["run_id"] for x in lines}, {res["run_id"]})
        joined = "".join(x["doc"] for x in sorted(lines, key=lambda x: x["seq"]))
        self.assertEqual(joined, sent["text"])
        doc = json.loads(joined)
        self.assertEqual((doc["parent_run_id"], doc["early_comparison_document"], len(doc["statements"])), (parent, True, 4000))
        self.assertTrue(all(len(x["doc"]) <= 200000 and x["total"] <= 1000 for x in lines))
        # the same document with a suffixed id (43 characters) is refused by the real op: this is the reason the early id is its own uuid
        with self.assertRaises(ValueError) as ctx:
            ops.send_evidence_via_function(fn, "read-compare", parent + "-comparison", sent["text"])
        self.assertIn("bad evidence chunk", str(ctx.exception))

    def test_op_memory_returns_the_five_numbers_only(self):
        info = {"used_memory": 100, "used_memory_rss": 150, "used_memory_peak": 120, "maxmemory": 0, "total_system_memory": 2000,
                "mem_fragmentation_ratio": 1.5, "used_memory_human": "100B", "secret_like": "x"}
        seen = []

        def falkor(**kw):
            return types.SimpleNamespace(connection=types.SimpleNamespace(ping=lambda: True, info=lambda section: seen.append(section) or info))

        import types
        ns = self._ns(falkordb=falkor)
        with mock.patch.dict("os.environ", self.ENV):
            out = ns["handler"]({"op": "memory"}, None)
        self.assertEqual(seen, ["memory"])
        self.assertEqual(out, {"used_memory": 100, "used_memory_rss": 150, "used_memory_peak": 120, "maxmemory": 0, "total_system_memory": 2000})

    def test_a_missing_number_is_zero_not_an_error(self):
        import types

        def falkor(**kw):
            return types.SimpleNamespace(connection=types.SimpleNamespace(ping=lambda: True, info=lambda section: {"used_memory": 5}))

        with mock.patch.dict("os.environ", self.ENV):
            out = self._ns(falkordb=falkor)["handler"]({"op": "memory"}, None)
        self.assertEqual(out["used_memory_rss"], 0)
        self.assertEqual(out["total_system_memory"], 0)

    def test_the_imports_and_the_s3_client_are_built_at_start_and_the_connection_stays_lazy(self):
        ns = self._ns()
        names = [c[0] for c in ns["_calls"]]
        self.assertEqual(names, ["client"])  # the S3 client exists after the start phase; no secret read, no connection yet
        self.assertIn("_IMPORT_MS", ns)
        self.assertIn("_S3_MS", ns)

    def test_an_unreachable_host_breaks_the_call_and_not_the_start(self):
        def boom(**kw):
            raise OSError("host unreachable")

        ns = self._ns(falkordb=boom)  # the start phase did not connect
        with mock.patch.dict("os.environ", self.ENV):
            with self.assertRaises(OSError):
                ns["handler"]({"op": "health"}, None)

    def test_the_first_call_logs_one_line_of_numbers_only(self):
        import contextlib
        import json as _json
        ns = self._ns()
        buf = io.StringIO()
        with mock.patch.dict("os.environ", self.ENV), contextlib.redirect_stdout(buf):
            self.assertEqual(ns["handler"]({"op": "health"}, None), {"ok": True, "module_version": 60003, "config": {"RESULTSET_SIZE": 10000, "TIMEOUT_DEFAULT": 1000}})
            ns["handler"]({"op": "health"}, None)
        cold = [line for line in buf.getvalue().splitlines() if line.startswith("[GRAPH-COLD]")]
        self.assertEqual(len(cold), 1)  # once per container, not once per call
        doc = _json.loads(cold[0].split(" ", 1)[1])
        self.assertEqual(sorted(doc), ["connect_ms", "import_ms", "s3_client_ms", "secret_ms"])
        self.assertTrue(all(isinstance(v, int) for v in doc.values()))

    def test_the_evidence_op_prints_one_prefixed_line_and_refuses_bad_chunks(self):
        import contextlib
        h = self._handler()
        good = {"op": "evidence", "doc": '{"a":1}', "seq": 0, "total": 1, "run_id": "a" * 32, "command": "probe"}
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(h(dict(good), None), {"ok": True})
        self.assertTrue(buf.getvalue().startswith("GRAPH_EVIDENCE {"))
        self.assertEqual(len(buf.getvalue().strip().splitlines()), 1)
        for bad in (dict(good, doc={"a": 1}), dict(good, seq=1), dict(good, doc="x" * 200001), dict(good, run_id="zz"), dict(good, command="query")):
            with self.assertRaises(ValueError):
                h(bad, None)

    def test_the_function_never_logs_parameters_or_rows(self):
        fn = (self.root / "infrastructure" / "graph-plane" / "graph-function.yaml").read_text()
        served = fn.split("def _served", 1)[1].split("def _value", 1)[0]
        served = "\n".join(line for line in served.splitlines() if not line.strip().startswith("#"))
        for forbidden in ("params", "cypher", "rows", "result_set"):
            self.assertNotIn(forbidden, served)

    def test_a_real_load_needs_a_vector_mode(self):
        self.assertIn("a real export-load needs vectors", self.wf)


class GraphFunctionReadsTests(OpsWorkflowTests):
    """ENC-TSK-T87-0E: typed graph values, write counters, engine version, the transaction op and the reply limit, against a fake client."""

    COUNTERS0 = {"nodes_created": 0, "nodes_deleted": 0, "relationships_created": 0, "relationships_deleted": 0, "properties_set": 0}

    @staticmethod
    def _result(rows, header=None, **counters):
        return types.SimpleNamespace(header=header if header is not None else [[1, "x"]], result_set=rows, **counters)

    def _client(self, result=None, seen=None, pipeline_replies=None, pipe_seen=None):
        class _Graph:
            name = "g"

            def _build_params_header(self, params):
                return "CYPHER " + " ".join("%s=%r" % kv for kv in sorted(params.items())) + " " if params else ""

            def _answer(self, kind, cypher, params):
                if seen is not None:
                    seen.append((kind, cypher, params))
                if isinstance(result, Exception):
                    raise result
                return result

            def query(self, cypher, params=None):
                return self._answer("query", cypher, params)

            def ro_query(self, cypher, params=None):
                return self._answer("ro_query", cypher, params)

        class _Pipe:
            def execute_command(self, *cmd):
                pipe_seen.append(cmd)

            def execute(self, raise_on_error=True):
                assert raise_on_error is False
                return pipeline_replies

        return lambda **kw: types.SimpleNamespace(
            connection=types.SimpleNamespace(ping=lambda: True, execute_command=_fake_execute, pipeline=lambda transaction: _Pipe() if transaction else None),
            select_graph=lambda name: _Graph())

    def _run(self, event, **kw):
        ns = self._ns(falkordb=self._client(**kw))
        with mock.patch.dict("os.environ", self.ENV):
            return ns["handler"](event, None)

    def test_plain_rows_keep_their_old_keys_and_values(self):
        out = self._run({"op": "query", "graph": "g", "cypher": "RETURN 1"}, result=self._result([[1, "a", None, [1, 2], {"k": 1.5}]]))
        self.assertEqual(out["header"], [[1, "x"]])
        self.assertEqual(out["rows"], [[1, "a", None, [1, 2], {"k": 1.5}]])
        self.assertEqual(sorted(out), ["counters", "header", "rows"])

    def test_write_counters_are_returned_and_default_to_zero(self):
        out = self._run({"op": "query", "graph": "g", "cypher": "x"}, result=self._result([], nodes_created=2, properties_set=5))
        self.assertEqual(out["counters"], dict(self.COUNTERS0, nodes_created=2, properties_set=5))

    def test_node_relationship_and_path_come_back_as_structured_values_and_a_plain_map_stays_a_map(self):
        Node, Edge, Path = (type(n, (), {}) for n in ("Node", "Edge", "Path"))
        a, b, e = Node(), Node(), Edge()
        a.id, a.labels, a.properties = 1, ["Task"], {"k": "v"}
        b.id, b.labels, b.properties = 2, [], {}
        e.id, e.relation, e.src_node, e.dest_node, e.properties = 7, "R", 1, b, {"w": 2}
        p = Path()
        p.nodes, p.edges = (lambda: [a, b]), (lambda: [e])
        lookalike = {"kind": "node", "id": 9, "labels": ["X"], "properties": {}}
        out = self._run({"op": "query", "graph": "g", "cypher": "x"}, result=self._result([[a, e, p, [a], {"m": b}, lookalike]]))
        na = {"$graph": "node", "id": 1, "labels": ["Task"], "properties": {"k": "v"}}
        nb = {"$graph": "node", "id": 2, "labels": [], "properties": {}}
        rel = {"$graph": "relationship", "id": 7, "type": "R", "properties": {"w": 2}, "start": 1, "end": 2}
        self.assertEqual(out["rows"], [[na, rel, {"$graph": "path", "nodes": [na, nb], "relationships": [rel]}, [na], {"m": nb}, lookalike]])

    # ---- ENC-TSK-T87-2A: omit_properties (node values without the named properties)
    @staticmethod
    def _nodes(n, with_embedding=True):
        import random
        rnd = random.Random(7)
        Node = type("Node", (), {})
        out = []
        for i in range(n):
            x = Node()
            x.id, x.labels = i, ["Task"]
            x.properties = {"record_id": f"ENC-TSK-{i}", "project_id": "enceladus", "title": f"title {i} " + "w" * 60, "status": "open"}
            if with_embedding:                                    # a float32 as the engine hands it over: a double with a long repr
                x.properties["embedding"] = [float(__import__("struct").unpack("f", __import__("struct").pack("f", rnd.uniform(-1, 1)))[0]) for _ in range(256)]
            out.append(x)
        return out

    def test_omit_properties_leaves_the_property_out_of_node_values_and_says_so(self):
        rows = [[n] for n in self._nodes(3)]
        base = self._run({"op": "query", "graph": "g", "cypher": "x", "read_only": True}, result=self._result(rows))
        cut = self._run({"op": "query", "graph": "g", "cypher": "x", "read_only": True, "omit_properties": ["embedding"]}, result=self._result(rows))
        for b, c in zip(base["rows"], cut["rows"]):
            nb, nc = b[0], c[0]
            self.assertIn("embedding", nb["properties"])
            self.assertNotIn("omitted", nb)
            self.assertNotIn("embedding", nc["properties"])
            self.assertEqual(nc["omitted"], ["embedding"])                    # the fact that the value existed is kept
            self.assertEqual({k: v for k, v in nb["properties"].items() if k != "embedding"}, nc["properties"])
            self.assertEqual((nb["id"], nb["labels"]), (nc["id"], nc["labels"]))

    def test_without_the_field_the_reply_is_exactly_what_it_was_and_an_empty_list_is_the_same(self):
        rows = [[n] for n in self._nodes(2)]
        plain = self._run({"op": "query", "graph": "g", "cypher": "x"}, result=self._result(rows))
        for absent in ({"omit_properties": []}, {"omit_properties": None}):
            self.assertEqual(self._run(dict({"op": "query", "graph": "g", "cypher": "x"}, **absent), result=self._result(rows)), plain)

    def test_a_node_without_the_property_carries_no_omitted_key_and_paths_and_maps_are_cut_too(self):
        Path = type("Path", (), {})
        a, b = self._nodes(1)[0], self._nodes(1, with_embedding=False)[0]
        p = Path()
        p.nodes, p.edges = (lambda: [a, b]), (lambda: [])
        out = self._run({"op": "query", "graph": "g", "cypher": "x", "omit_properties": ["embedding"]}, result=self._result([[p, {"m": a}, b]]))
        path, mp, plain = out["rows"][0]
        self.assertEqual([n.get("omitted") for n in path["nodes"]], [["embedding"], None])
        self.assertEqual(mp["m"]["omitted"], ["embedding"])
        self.assertNotIn("omitted", plain)

    def test_a_bad_omit_list_is_refused_before_the_engine_and_a_transaction_ignores_it(self):
        for bad in ("embedding", ["a b"], [1], ["x"] * 9, [{"k": 1}]):
            seen = []
            with self.assertRaises(ValueError):
                self._run({"op": "query", "graph": "g", "cypher": "x", "omit_properties": bad}, result=self._result([]), seen=seen)
            self.assertEqual(seen, [])                                          # the engine was never asked

    def test_reply_bytes_of_a_chunk_of_200_nodes_before_and_after(self):
        import contextlib
        rows = [[n] for n in self._nodes(200)]

        def bytes_of(event):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self._run(event, result=self._result(rows))
            line = [x for x in out.getvalue().splitlines() if x.startswith("[GRAPH-OP] ")][0]
            return json.loads(line.split(" ", 1)[1])["reply_bytes"]

        before = bytes_of({"op": "query", "graph": "g", "cypher": "x", "read_only": True})
        after = bytes_of({"op": "query", "graph": "g", "cypher": "x", "read_only": True, "omit_properties": ["embedding"]})
        self.assertGreater(before, 4 * after)                                   # the embedding is most of a node value
        print(f"\n[T87-2A] 200 synthetic nodes: reply {before} bytes with the embedding, {after} without ({100 * (before - after) // before} percent less)")

    def test_health_returns_the_module_version_and_the_two_limits(self):
        self.assertEqual(self._run({"op": "health"}), {"ok": True, "module_version": 60003, "config": {"RESULTSET_SIZE": 10000, "TIMEOUT_DEFAULT": 1000}})

    def test_a_read_only_query_runs_as_ro_query(self):
        seen = []
        self._run({"op": "query", "graph": "g", "cypher": "MATCH (n) RETURN n", "read_only": True}, result=self._result([]), seen=seen)
        self._run({"op": "query", "graph": "g", "cypher": "CREATE (n)"}, result=self._result([]), seen=seen)
        self.assertEqual([s[0] for s in seen], ["ro_query", "query"])

    def test_a_reply_over_the_limit_is_an_error_body_never_a_cut_result(self):
        out = self._run({"op": "query", "graph": "g", "cypher": "x"}, result=self._result([["x" * 5500001]]))
        self.assertEqual(out["error"], "reply_too_large")
        self.assertGreater(out["bytes"], 5500000)
        self.assertNotIn("rows", out)

    def test_a_transaction_is_one_pipeline_and_answers_per_statement(self):
        pipe_seen = []
        import sys
        fake_mod = types.ModuleType("falkordb.query_result")
        fake_mod.QueryResult = lambda graph, reply: self._result([[reply]], nodes_created=1) if reply != "bad" else (_ for _ in ()).throw(RuntimeError("bad reply"))
        saved = sys.modules.get("falkordb.query_result")
        sys.modules["falkordb.query_result"] = fake_mod
        try:
            out = self._run({"op": "transaction", "graph": "g", "statements": [
                {"query": "CREATE (:A {k: $k})", "params": {"k": 1}}, {"cypher": "CREATE (:B)"}, {"query": "CREATE (:C)"}]},
                pipeline_replies=["r1", RuntimeError("Division by zero"), "r3"], pipe_seen=pipe_seen)
        finally:
            if saved is None:
                sys.modules.pop("falkordb.query_result", None)
            else:
                sys.modules["falkordb.query_result"] = saved
        self.assertEqual(len(pipe_seen), 3)
        self.assertEqual(pipe_seen[0][:2], ("GRAPH.QUERY", "g"))
        self.assertIn("CREATE (:A {k: $k})", pipe_seen[0][2])
        self.assertEqual(out["failed_index"], 1)
        self.assertEqual([("error" in r) for r in out["results"]], [False, True, False])  # later statements still ran
        self.assertEqual(out["results"][1]["error"], "Division by zero")
        self.assertEqual(out["results"][0]["rows"], [["r1"]])
        self.assertEqual(out["results"][0]["counters"]["nodes_created"], 1)

    def test_a_transaction_without_statements_is_refused(self):
        for bad in (None, [], [{"params": {}}]):
            with self.assertRaises(ValueError):
                self._run({"op": "transaction", "graph": "g", "statements": bad}, pipeline_replies=[], pipe_seen=[])

    # The shared sample file (one request and reply per kind, the same bytes on the seam side): the real inline code must give exactly these replies.
    SAMPLES = pathlib.Path(__file__).with_name("graph-function-samples.json")

    @staticmethod
    def _engine_value(v):
        """The client object the engine's driver would hand the function for a tagged reply value (the inverse of the function's encoding)."""
        if isinstance(v, dict) and "$graph" in v:
            kind = v["$graph"]
            if kind == "node":
                n = type("Node", (), {})()
                n.id, n.labels, n.properties = v["id"], v["labels"], v["properties"]
                return n
            if kind == "relationship":
                e = type("Edge", (), {})()
                e.id, e.relation, e.src_node, e.dest_node, e.properties = v["id"], v["type"], v["start"], v["end"], v["properties"]
                return e
            p = type("Path", (), {})()
            nodes = [GraphFunctionReadsTests._engine_value(x) for x in v["nodes"]]
            edges = [GraphFunctionReadsTests._engine_value(x) for x in v["relationships"]]
            p.nodes, p.edges = (lambda: nodes), (lambda: edges)
            return p
        if isinstance(v, dict):
            return {k: GraphFunctionReadsTests._engine_value(x) for k, x in v.items()}
        if isinstance(v, list):
            return [GraphFunctionReadsTests._engine_value(x) for x in v]
        return v

    def _engine_result(self, entry):
        return self._result(self._engine_value(entry["rows"]), header=entry["header"], **entry["counters"])

    def test_the_real_function_gives_exactly_the_sample_replies(self):
        import sys
        cases = json.loads(self.SAMPLES.read_text())["cases"]
        self.assertEqual([c["name"] for c in cases], [
            "query_rows_and_counters", "query_graph_values", "transaction_ok", "transaction_entry_error_later_statements_still_ran", "reply_too_large", "health"])
        for case in cases:
            with self.subTest(case["name"]):
                req, reply = case["request"], case["reply"]
                if req["op"] == "query" and "error" in reply:
                    filler = {"header": [[1, "x"]], "rows": [[""]], "counters": dict(self.COUNTERS0)}
                    row = "x" * (reply["bytes"] - len(json.dumps(filler)))
                    got = self._run(req, result=self._result([[row]], header=[[1, "x"]]))
                elif req["op"] == "query":
                    seen = []
                    got = self._run(req, result=self._engine_result(reply), seen=seen)
                    self.assertEqual(seen[0][0], "ro_query" if req.get("read_only") else "query")
                    self.assertEqual((seen[0][1], seen[0][2]), (req["cypher"], req["params"]))
                elif req["op"] == "transaction":
                    entries = reply["results"]
                    replies = [RuntimeError(e["error"]) if "error" in e else ("ok", i) for i, e in enumerate(entries)]
                    fake_mod = types.ModuleType("falkordb.query_result")
                    fake_mod.QueryResult = lambda graph, r: self._engine_result(entries[r[1]])
                    pipe_seen = []
                    saved = sys.modules.get("falkordb.query_result")
                    sys.modules["falkordb.query_result"] = fake_mod
                    try:
                        got = self._run(req, pipeline_replies=replies, pipe_seen=pipe_seen)
                    finally:
                        if saved is None:
                            sys.modules.pop("falkordb.query_result", None)
                        else:
                            sys.modules["falkordb.query_result"] = saved
                    self.assertEqual(len(pipe_seen), len(req["statements"]))
                else:
                    cfg = reply["config"]

                    def execute(*a, _cfg=cfg):
                        if a[:2] == ("GRAPH.CONFIG", "GET"):
                            return [a[2], _cfg[a[2]]]
                        return [["name", "graph", "ver", reply["module_version"]]]

                    ns = self._ns(falkordb=lambda **kw: types.SimpleNamespace(
                        connection=types.SimpleNamespace(ping=lambda: True, execute_command=execute)))
                    with mock.patch.dict("os.environ", self.ENV):
                        got = ns["handler"](req, None)
                self.assertEqual(got, reply)

    def test_health_is_not_kept_while_a_value_is_missing_and_is_kept_when_complete(self):
        answers = {"RESULTSET_SIZE": None}
        calls = []

        def execute(*a):
            calls.append(a)
            if a[:2] == ("GRAPH.CONFIG", "GET"):
                if answers.get(a[2], 1) is None:
                    raise RuntimeError("unknown config")
                return [a[2], 7]
            return [["name", "graph", "ver", 60003]]

        ns = self._ns(falkordb=lambda **kw: types.SimpleNamespace(connection=types.SimpleNamespace(ping=lambda: True, execute_command=execute)))
        with mock.patch.dict("os.environ", self.ENV):
            first = ns["handler"]({"op": "health"}, None)
            self.assertEqual(first["config"], {"RESULTSET_SIZE": None, "TIMEOUT_DEFAULT": 7})
            answers.clear()
            second = ns["handler"]({"op": "health"}, None)  # asked again: the incomplete answer was not kept
            self.assertEqual(second["config"], {"RESULTSET_SIZE": 7, "TIMEOUT_DEFAULT": 7})
            n = len(calls)
            ns["handler"]({"op": "health"}, None)
            self.assertEqual(len(calls), n)  # the complete answer is kept for the life of the container

    @unittest.skipUnless(os.environ.get("T87_SCRATCH_ENGINE_PORT"), "needs a scratch engine on loopback (T87_SCRATCH_ENGINE_PORT)")
    def test_on_a_scratch_engine_the_transaction_keeps_what_the_engine_keeps_and_values_are_typed(self):
        from falkordb import FalkorDB
        db = FalkorDB(host="127.0.0.1", port=int(os.environ["T87_SCRATCH_ENGINE_PORT"]))
        ns = self._ns(falkordb=lambda **kw: db)
        graph = "t87_" + os.urandom(4).hex()
        try:
            with mock.patch.dict("os.environ", self.ENV):
                h = ns["handler"]
                done = h({"op": "transaction", "graph": graph, "statements": [
                    {"query": "UNWIND $rows AS r MERGE (n:N {k: r.k}) SET n += r.props", "params": {"rows": [{"k": 1, "props": {"a": 1}}, {"k": 2, "props": {"a": 2}}]}},
                    {"query": "CREATE (:Z {k: 1})"},
                    {"query": "MATCH (a:N {k: 1}) SET a.q = 1 / 0"},
                    {"query": "MATCH (a:N {k: $x}), (b:N {k: $y}) MERGE (a)-[:R]->(b)", "params": {"x": 1, "y": 2}}]}, None)
                self.assertEqual(done["failed_index"], 2)
                self.assertEqual(done["results"][0]["counters"]["nodes_created"], 2)
                self.assertIn("error", done["results"][2])
                self.assertEqual(done["results"][3]["counters"]["relationships_created"], 1)  # the statement after the failure still ran
                self.assertEqual(h({"op": "query", "graph": graph, "cypher": "MATCH (n:Z) RETURN count(n) AS c", "read_only": True}, None)["rows"], [[1]])
                got = h({"op": "query", "graph": graph, "cypher": "MATCH p = (a:N)-[r:R]->(b:N) RETURN a, r, p, {kind: 'node'} AS m"}, None)["rows"][0]
                self.assertEqual(got[0]["$graph"], "node")
                self.assertEqual((got[1]["$graph"], got[1]["type"]), ("relationship", "R"))
                self.assertEqual([x["$graph"] for x in got[2]["nodes"]], ["node", "node"])
                self.assertEqual(got[3], {"kind": "node"})
                self.assertGreaterEqual(h({"op": "health"}, None)["module_version"], 60000)
        finally:
            db.select_graph(graph).delete()


class GraphFunctionQueueFullTests(unittest.TestCase):
    """ENC-TSK-T87-1R: the engine refuses a query at admission when its queue is full. That one command is sent again; nothing else is."""

    REFUSAL = "Max pending queries exceeded"
    root = pathlib.Path(__file__).resolve().parents[2]
    ENV, COUNTERS0 = OpsWorkflowTests.ENV, GraphFunctionReadsTests.COUNTERS0
    _ns, _client, _run = OpsWorkflowTests._ns, GraphFunctionReadsTests._client, GraphFunctionReadsTests._run
    _result = staticmethod(GraphFunctionReadsTests._result)
    ResponseError = type("ResponseError", (Exception,), {})   # the handler matches the client's type name and the exact text

    def _engine(self, replies, sent):
        """A graph whose query() goes through self.execute_command, as the client's does; replies are popped in order, the last one repeats."""
        outer = self

        class _Graph:
            name = "g"

            def __init__(self):
                self.execute_command = self.send

            def send(self, *cmd):
                sent.append(cmd)
                outer.clock[0] += 0.125          # the time the engine takes
                reply = replies.pop(0) if len(replies) > 1 else replies[0]
                if isinstance(reply, Exception):
                    raise reply
                return reply

            def query(self, cypher, params=None):
                rows = self.execute_command("GRAPH.QUERY", "g", cypher)
                return outer._result(rows)

        return lambda **kw: types.SimpleNamespace(connection=types.SimpleNamespace(ping=lambda: True), select_graph=lambda name: _Graph())

    def _call(self, replies, event=None):
        import contextlib
        sent, slept, out = [], [], io.StringIO()
        ns = self._ns(falkordb=self._engine(replies, sent))
        clock = self.clock = [1000.0]

        def sleep(s):
            slept.append(s)
            clock[0] += s
        ns["time"] = types.SimpleNamespace(time=lambda: clock[0], sleep=sleep)
        error = result = None
        with mock.patch.dict("os.environ", self.ENV), contextlib.redirect_stdout(out):
            try:
                result = ns["handler"](event or {"op": "query", "graph": "g", "cypher": "CREATE (n)"}, None)
            except Exception as exc:
                error = exc
        line = [x for x in out.getvalue().splitlines() if x.startswith("[GRAPH-OP] ")]
        self.assertEqual(len(line), 1)
        return result, error, sent, slept, json.loads(line[0].split(" ", 1)[1])

    def test_a_refusal_then_success_answers_and_counts_the_retries(self):
        result, error, sent, slept, line = self._call([self.ResponseError(self.REFUSAL)] * 6 + [[[1]]])
        self.assertIsNone(error)
        self.assertEqual(result["rows"], [[1]])
        self.assertEqual(len(sent), 7)
        self.assertEqual(len(set(sent)), 1)                       # the same command every time
        self.assertEqual(sorted(line), ["engine_ms", "err", "graph", "ms", "ok", "op", "reply_bytes", "retries", "row_count"])
        self.assertEqual((line["row_count"], line["reply_bytes"]), (1, len(json.dumps(result, default=str))))   # ENC-TSK-T87-1Z: numbers only, the reply itself unchanged
        self.assertEqual(line["engine_ms"], 875)                  # seven sends of 125 ms; the waits are not in it
        self.assertAlmostEqual(line["ms"], 875 + 1000 * sum(slept), delta=2)
        self.assertEqual((line["ok"], line["retries"]), (True, 6))
        for n, wait in enumerate(slept):                          # random between half and the whole of 20 ms doubling, capped at 250 ms
            step = min(0.02 * 2 ** n, 0.25)
            self.assertTrue(step / 2 <= wait <= step, (n, wait))

    def test_the_log_line_carries_the_reply_size_and_row_count_and_never_content(self):
        result, error, sent, slept, line = self._call([[[1], [2], [3]]])
        self.assertIsNone(error)
        self.assertEqual(line["row_count"], 3)
        self.assertEqual(line["reply_bytes"], len(json.dumps(result, default=str)))
        for secret in ("CREATE", "rows\": ["):
            self.assertNotIn(secret, json.dumps(line))
        self.assertTrue(all(isinstance(line[k], int) for k in ("row_count", "reply_bytes")))
        result, error, sent, slept, line = self._call([RuntimeError("boom")])           # a failed op: zeros
        self.assertEqual((line["row_count"], line["reply_bytes"], line["ok"]), (0, 0, False))

    def test_a_refusal_until_the_budget_ends_raises_and_never_answers_empty(self):
        result, error, sent, slept, line = self._call([self.ResponseError(self.REFUSAL)])
        self.assertIsNone(result)
        self.assertEqual(str(error), self.REFUSAL)
        self.assertTrue(4.5 < sum(slept) <= 5.0, sum(slept))
        self.assertEqual((line["ok"], line["err"], line["retries"]), (False, "ResponseError", len(slept)))
        self.assertEqual(len(sent), len(slept) + 1)

    def test_no_other_error_is_sent_again(self):
        for other in (self.ResponseError("Query timed out"), self.ResponseError(self.REFUSAL + " by a UDF"), RuntimeError(self.REFUSAL), OSError("reset")):
            result, error, sent, slept, line = self._call([other])
            self.assertIs(error, other)
            self.assertEqual((len(sent), slept, line["retries"]), (1, [], 0))

    def test_a_statement_of_a_list_is_reported_and_the_list_is_sent_once(self):
        import sys
        fake_mod = types.ModuleType("falkordb.query_result")
        fake_mod.QueryResult = lambda graph, reply: self._result([[reply]])
        saved = sys.modules.get("falkordb.query_result")
        sys.modules["falkordb.query_result"] = fake_mod
        pipe_seen = []
        try:
            out = self._run({"op": "transaction", "graph": "g", "statements": [{"query": "CREATE (:A)"}, {"query": "CREATE (:B)"}]},
                            pipeline_replies=["r1", self.ResponseError(self.REFUSAL)], pipe_seen=pipe_seen)
        finally:
            if saved is None:
                sys.modules.pop("falkordb.query_result", None)
            else:
                sys.modules["falkordb.query_result"] = saved
        self.assertEqual(len(pipe_seen), 2)
        self.assertEqual(out["results"][1], {"error": self.REFUSAL})
        self.assertEqual(out["failed_index"], 1)

    def test_engine_time_of_a_list_is_its_one_round_trip(self):
        import contextlib
        import sys
        clock = [1000.0]

        class _Pipe:
            def execute_command(self, *cmd):
                pass

            def execute(self, raise_on_error=True):
                clock[0] += 0.25
                return ["r1"]

        class _Graph:
            name = "g"

            def _build_params_header(self, params):
                return ""

        def reading(graph, reply):
            clock[0] += 0.5                                       # unpacking is the function's own time
            return self._result([[reply]])

        fake_mod = types.ModuleType("falkordb.query_result")
        fake_mod.QueryResult = reading
        ns = self._ns(falkordb=lambda **kw: types.SimpleNamespace(
            connection=types.SimpleNamespace(ping=lambda: True, pipeline=lambda transaction: _Pipe()), select_graph=lambda name: _Graph()))
        ns["time"] = types.SimpleNamespace(time=lambda: clock[0], sleep=None)
        out = io.StringIO()
        with mock.patch.dict("os.environ", self.ENV), mock.patch.dict(sys.modules, {"falkordb.query_result": fake_mod}), contextlib.redirect_stdout(out):
            ns["handler"]({"op": "transaction", "graph": "g", "statements": [{"query": "CREATE (:A)"}]}, None)
        line = json.loads([x for x in out.getvalue().splitlines() if x.startswith("[GRAPH-OP] ")][0].split(" ", 1)[1])
        self.assertEqual((line["engine_ms"], line["ms"]), (250, 750))
        self.assertEqual(line["row_count"], 1)                    # ENC-TSK-T87-1Z: the rows of all the statements of a list
        self.assertGreater(line["reply_bytes"], 0)

    @unittest.skipUnless(importlib.util.find_spec("falkordb"), "needs the falkordb client library")
    def test_with_the_real_client_a_refused_schema_read_does_not_send_the_write_again(self):
        from falkordb.graph import Graph
        sent, refused = [], [True]

        def execute_command(*cmd):
            sent.append(cmd[0:3])
            if "DB.LABELS" in cmd[2]:
                if refused:
                    refused.pop()
                    raise self.ResponseError(self.REFUSAL)
                return [[[1, "label"]], [[[2, "Task"]]], []]
            if "CREATE" in cmd[2]:
                return [[[1, "n"]], [[[8, [1, [0], []]]]], ["Nodes created: 1"]]   # a node with label id 0: reading it asks for the names
            return [[[1, "x"]], [], []]

        client = types.SimpleNamespace(execute_command=execute_command)
        ns = self._ns(falkordb=lambda **kw: types.SimpleNamespace(
            connection=types.SimpleNamespace(ping=lambda: True), select_graph=lambda name: Graph(client, name)))
        with mock.patch.dict("os.environ", self.ENV):
            out = ns["handler"]({"op": "query", "graph": "g", "cypher": "CREATE (n:Task) RETURN n"}, None)
        self.assertEqual(out["rows"][0][0]["labels"], ["Task"])
        self.assertEqual(sum("CREATE" in c[2] for c in sent), 1)
        self.assertEqual(sum("DB.LABELS" in c[2] for c in sent), 2)

    def test_the_reply_is_the_same_bytes_as_the_two_pass_form(self):
        Node, Edge, Path = (type(n, (), {}) for n in ("Node", "Edge", "Path"))
        a, b, e = Node(), Node(), Edge()
        a.id, a.labels, a.properties = 1, ["Task"], {"k": "v", "n": None, "f": 0.1 + 0.2, "u": "h\u00e9 \u2014 \u65e5\u672c \U0001f600"}
        b.id, b.labels, b.properties = 2, [], {"inf": float("inf")}
        e.id, e.relation, e.src_node, e.dest_node, e.properties = 7, "R", 1, b, {"w": 1e-07, "when": datetime.date(2026, 12, 26)}
        p = Path()
        p.nodes, p.edges = (lambda: [a, b]), (lambda: [e])
        rows = [[a, e, p, None, -0.0, 1e300, "\u2028", {1: "int key"}, (1, 2)]]
        ns = self._ns(falkordb=self._client(result=self._result(rows)))
        with mock.patch.dict("os.environ", self.ENV):
            got = ns["handler"]({"op": "query", "graph": "g", "cypher": "x"}, None)
        before = {"header": [[1, "x"]], "rows": ns["_value"](rows), "counters": dict(self.COUNTERS0)}
        before = json.loads(json.dumps(before, default=str))
        self.assertEqual(json.dumps(got), json.dumps(before))     # what the runtime serializes is the same text

    def test_the_function_has_one_full_processor(self):
        text = (self.root / "infrastructure" / "graph-plane" / "graph-function.yaml").read_text()
        template = load_template_refusing_duplicate_keys(text)
        self.assertEqual(template["Resources"]["GraphFunction"]["Properties"]["MemorySize"], 1769)
        self.assertNotIn("256 MB", text)


class OpsPartRoutingTests(unittest.TestCase):
    """ENC-TSK-U35: part ops of graph-plane-deploy.yml. GitHub dispatches only a workflow whose file is on the default branch, and
    graph-plane-deploy.yml is on main while graph-plane-ops.yml is on v4/main only. The ops part is gamma only and v4/main only, runs the
    same steps as graph-plane-ops.yml inline, and every other part skips it."""

    @classmethod
    def setUpClass(cls):
        try:
            import yaml
        except ImportError:  # pragma: no cover
            raise unittest.SkipTest("PyYAML not installed")
        root = pathlib.Path(__file__).resolve().parents[2]
        cls.wf = yaml.safe_load((root / ".github" / "workflows" / "graph-plane-deploy.yml").read_text())
        cls.jobs = cls.wf["jobs"]
        cls.inputs = cls.wf[True]["workflow_dispatch"]["inputs"] if True in cls.wf else cls.wf["on"]["workflow_dispatch"]["inputs"]

    def test_the_dispatch_stays_inside_github_limit_of_25_inputs(self):
        # docs.github.com, workflow syntax, on.workflow_dispatch.inputs: at most 25 top-level properties, 65,535 characters of payload
        self.assertLessEqual(len(self.inputs), 25)
        for name in ("command", "graph", "dry_run", "vectors", "confirm_graph", "trial"):
            self.assertIn(name, self.inputs)
            self.assertFalse(self.inputs[name]["required"], name)
        self.assertIn("ops", self.inputs["part"]["options"])
        self.assertEqual(self.inputs["command"]["options"], ["probe", "statement-run", "export-load", "ensure-vector-indexes", "empty-graph", "ensure-indexes", "compare-graphs", "repair-from-export", "read-compare"])
        self.assertEqual(self.inputs["confirm_graph"]["default"], "")
        self.assertIs(self.inputs["trial"]["default"], False)
        self.assertEqual(self.inputs["trial"]["type"], "boolean")
        self.assertEqual(self.inputs["vectors"]["options"], ["none", "vecf32", "plain", "skip"])
        # GitHub (and actionlint) reject an empty choice option: nothing in the dispatch block may offer one
        for name, spec in self.inputs.items():
            for option in spec.get("options", []):
                self.assertTrue(str(option), name)

    def test_the_commands_validate_inputs_accepts_are_exactly_the_options_of_the_command_input_and_its_error_text_names_them_all(self):
        """ENC-TSK-T87-0W: read-compare was an option of the input but refused by Validate inputs; a new command can no longer miss the list."""
        import re
        steps = self.jobs["ops"]["steps"]
        validate = next(st for st in steps if st.get("name") == "Validate inputs")["run"]
        case = re.search(r'case "\$\{COMMAND\}" in ([^)]*)\) ;; \*\) echo "::error::command must be ([^"]*)"', validate)
        self.assertIsNotNone(case, "the case line of Validate inputs was not found")
        accepted = case.group(1).split("|")
        self.assertEqual(sorted(accepted), sorted(self.inputs["command"]["options"]))
        self.assertEqual(accepted, self.inputs["command"]["options"])      # the same order too, so a diff reads as one line
        named = re.split(r", | or ", re.sub(r" \(got.*$", "", case.group(2)))
        self.assertEqual(sorted(named), sorted(self.inputs["command"]["options"]))
        self.assertIn("read-compare", accepted)

    def _first_step(self):
        steps = self.jobs["prepare"]["steps"]
        first = steps[0]
        self.assertEqual(first["if"], "inputs.part == 'ops'")
        return first

    def _run_refusal(self, plane, ref):
        import subprocess
        first = self._first_step()
        r = subprocess.run(["bash", "-c", first["run"]], env={"PLANE": plane, "GITHUB_REF": ref, "PATH": "/usr/bin:/bin"}, capture_output=True, text=True)
        return r.returncode, r.stdout + r.stderr

    def test_ops_on_production_is_refused_in_the_first_step(self):
        code, out = self._run_refusal("prod", "refs/heads/v4/main")
        self.assertNotEqual(code, 0)
        self.assertIn("gamma plane only", out)

    def test_ops_on_any_ref_but_v4_main_is_refused_in_the_first_step(self):
        for ref in ("refs/heads/main", "refs/heads/agent/x", "refs/tags/v1"):
            code, out = self._run_refusal("gamma", ref)
            self.assertNotEqual(code, 0, ref)
            self.assertIn("v4/main only", out)

    def test_ops_on_gamma_from_v4_main_passes_the_first_step(self):
        self.assertEqual(self._run_refusal("gamma", "refs/heads/v4/main")[0], 0)

    def test_the_first_step_runs_before_anything_that_touches_the_repository_or_aws(self):
        steps = self.jobs["prepare"]["steps"]
        self.assertNotIn("uses", steps[0])
        self.assertNotIn("aws", steps[0]["run"].lower().replace("::error::", ""))

    def test_stack_steps_of_prepare_skip_ops(self):
        gated = ("Resolve the engine image pin", "Validate every input", "Refuse production while", "Persistent-cost scan", "Lint the graph plane", "Resolve stack, template")
        for name in gated:
            step = next(s for s in self.jobs["prepare"]["steps"] if s.get("name", "").startswith(name))
            self.assertIn("inputs.part != 'ops'", str(step["if"]), name)

    def test_health_gate_plan_and_apply_skip_ops(self):
        for name in ("health_gate", "plan", "apply"):
            self.assertIn("inputs.part != 'ops'", str(self.jobs[name]["if"]), name)

    def test_the_ops_job_runs_only_for_ops_on_gamma_in_the_gamma_environment(self):
        job = self.jobs["ops"]
        cond = str(job["if"])
        self.assertIn("inputs.part == 'ops'", cond)
        self.assertIn("inputs.plane == 'gamma'", cond)
        self.assertEqual(job["environment"], "gamma")
        self.assertEqual(job["needs"], "prepare")
        self.assertEqual(job["permissions"], {"contents": "read", "id-token": "write"})
        self.assertNotIn("prod", str(job).replace("production", ""))
        self.assertEqual([j for j in self.jobs if "'ops'" in str(self.jobs[j].get("if", "")) and "== 'ops'" in str(self.jobs[j]["if"])], ["ops"])

    def test_the_ops_job_refuses_other_refs_again_and_validates_the_inputs(self):
        names = [s.get("name") for s in self.jobs["ops"]["steps"]]
        self.assertEqual(names[0], "Refuse refs other than v4/main")
        self.assertIn("refs/heads/v4/main", self.jobs["ops"]["steps"][0]["run"])
        validate = next(s for s in self.jobs["ops"]["steps"] if s["name"] == "Validate inputs")["run"]
        for must in ("probe|statement-run|export-load", "^[A-Za-z0-9._-]{1,64}$", "a real export-load needs vectors"):
            self.assertIn(must, validate)

    def test_the_ops_job_runs_the_script_for_gamma_only_with_the_function_sink(self):
        mine = {s["name"]: s for s in self.jobs["ops"]["steps"]}
        run = mine["Run the script"]["run"]
        self.assertIn("graph_plane_ops.py", run)
        self.assertIn("--plane gamma", run)
        self.assertIn("--evidence-sink function", run)
        self.assertNotIn("inputs.plane", run)
        self.assertEqual(mine["Configure AWS credentials (CloudFormation deploy role)"]["with"]["role-to-assume"], "${{ secrets.AWS_CLOUDFORMATION_ROLE_TO_ASSUME }}")
        self.assertEqual(set(self.jobs["ops"]["env"]), {"COMMAND", "GRAPH", "DRY_RUN", "VECTORS", "CONFIRM_GRAPH", "TRIAL", "FLOW_WEIGHT_MODE", "SWITCH_TIME", "UPDATES_DIGEST", "RUN_TS"})
        # every command the workflow offers is a command the script has
        script = (pathlib.Path(__file__).with_name("graph_plane_ops.py")).read_text()
        for command in self.inputs["command"]["options"]:
            self.assertIn(f'"{command}"', script, command)

    def _validate(self, command, graph, dry_run, vectors, confirm_graph="", trial="false", flow_weight_mode="strict", switch_time="", updates_digest="", run_ts=""):
        import subprocess
        run = next(s for s in self.jobs["ops"]["steps"] if s["name"] == "Validate inputs")["run"]
        r = subprocess.run(["bash", "-c", run], env={"COMMAND": command, "GRAPH": graph, "DRY_RUN": dry_run, "VECTORS": vectors,
                                                     "CONFIRM_GRAPH": confirm_graph, "TRIAL": trial, "FLOW_WEIGHT_MODE": flow_weight_mode,
                                                     "SWITCH_TIME": switch_time, "UPDATES_DIGEST": updates_digest, "RUN_TS": run_ts, "PATH": "/usr/bin:/bin"},
                           capture_output=True, text=True)
        return r.returncode

    def _args(self, command, graph, dry_run, vectors="none", confirm_graph="", trial="false", flow_weight_mode="strict", switch_time="", updates_digest="", run_ts=""):
        """The argument line the 'Run the script' step builds: python3 is replaced by a printf, so nothing runs."""
        import subprocess
        run = next(s for s in self.jobs["ops"]["steps"] if s["name"] == "Run the script")["run"]
        run = run.replace("python3 infrastructure/graph-plane/graph_plane_ops.py", "printf '%s\\n'")
        r = subprocess.run(["bash", "-c", run], env={"COMMAND": command, "GRAPH": graph, "DRY_RUN": dry_run, "VECTORS": vectors,
                                                     "CONFIRM_GRAPH": confirm_graph, "TRIAL": trial, "FLOW_WEIGHT_MODE": flow_weight_mode, "SWITCH_TIME": switch_time, "UPDATES_DIGEST": updates_digest, "RUN_TS": run_ts, "GITHUB_RUN_ID": "1",
                                                     "PATH": "/usr/bin:/bin"}, capture_output=True, text=True)
        return r.stdout.split()

    def test_run_ts_is_for_export_load_and_compare_graphs_only_and_is_passed_on(self):
        ts = "20261223T032049Z"
        self.assertEqual(self._validate("export-load", "rehearsal-20261223", "true", "none", run_ts=ts), 0)
        self.assertEqual(self._validate("compare-graphs", "rehearsal-20261223", "true", "none", run_ts=ts), 0)
        self.assertNotEqual(self._validate("probe", "g", "true", "none", run_ts=ts), 0)
        self.assertNotEqual(self._validate("export-load", "rehearsal-x", "true", "none", run_ts="2026-12-23"), 0)
        self.assertEqual(self._args("export-load", "rehearsal-20261223", "true", run_ts=ts)[-2:], ["--run-ts", ts])
        self.assertNotIn("--run-ts", self._args("export-load", "rehearsal-20261223", "true"))

    def test_updates_digest_is_a_writing_repair_input_checked_and_passed_on(self):
        self.assertEqual(self.inputs["updates_digest"]["default"], "")
        h = "ab" * 32
        self.assertEqual(self._validate("repair-from-export", "enceladus", "false", "none", "enceladus", switch_time="20261225T001500Z", updates_digest=h), 0)
        self.assertNotEqual(self._validate("repair-from-export", "enceladus", "false", "none", "enceladus", switch_time="20261225T001500Z", updates_digest="abc"), 0)
        self.assertNotEqual(self._validate("repair-from-export", "enceladus", "true", "none", switch_time="20261225T001500Z", updates_digest=h), 0)  # a dry run prints it
        self.assertNotEqual(self._validate("compare-graphs", "enceladus", "true", "none", updates_digest=h), 0)
        self.assertEqual(self._args("repair-from-export", "enceladus", "false", confirm_graph="enceladus", switch_time="20261225T001500Z", updates_digest=h)[-5:],
                         ["--updates-digest", h, "--confirm-graph", "enceladus", "--apply"])

    def test_the_flow_weight_repair_rides_on_flow_weight_mode_because_the_dispatch_is_at_its_25_inputs(self):
        # ENC-TSK-T87-0M: a 26th input would break GitHub's limit of 25, so the repair is the value 'repair' of flow_weight_mode
        self.assertEqual(len(self.inputs), 25)
        self.assertNotIn("flow_weights", self.inputs)
        self.assertEqual(self.inputs["flow_weight_mode"]["default"], "strict")
        # a dry run and a writing run of the flow-weight repair are valid; the writing run needs confirm_graph and NOT switch_time
        self.assertEqual(self._validate("repair-from-export", "enceladus", "true", "none", flow_weight_mode="repair"), 0)
        self.assertEqual(self._validate("repair-from-export", "enceladus", "false", "none", "enceladus", flow_weight_mode="repair"), 0)
        self.assertNotEqual(self._validate("repair-from-export", "enceladus", "false", "none", "", flow_weight_mode="repair"), 0)       # confirm_graph missing
        # refused for every other command, for compare-graphs, and with the inputs of the ordinary repair
        for command in ("probe", "statement-run", "export-load", "ensure-vector-indexes", "empty-graph", "ensure-indexes", "compare-graphs"):
            self.assertNotEqual(self._validate(command, "enceladus", "true", "none", flow_weight_mode="repair"), 0, command)
        self.assertNotEqual(self._validate("repair-from-export", "enceladus", "true", "none", flow_weight_mode="info"), 0)
        self.assertNotEqual(self._validate("repair-from-export", "enceladus", "true", "none", flow_weight_mode="repair", switch_time="20261225T001500Z"), 0)
        self.assertNotEqual(self._validate("repair-from-export", "enceladus", "false", "none", "enceladus", flow_weight_mode="repair", updates_digest="ab" * 32), 0)
        # the ordinary repair is unchanged: it still needs switch_time to write, and gets no --flow-weights
        self.assertNotEqual(self._validate("repair-from-export", "enceladus", "false", "none", "enceladus"), 0)
        self.assertEqual(self._validate("repair-from-export", "enceladus", "false", "none", "enceladus", switch_time="20261225T001500Z"), 0)
        self.assertNotIn("--flow-weights", self._args("repair-from-export", "enceladus", "false", confirm_graph="enceladus", switch_time="20261225T001500Z"))
        # the flag reaches the script for the repair only, and a dry run does not add --apply
        dry = self._args("repair-from-export", "enceladus", "true", flow_weight_mode="repair")
        self.assertIn("--flow-weights", dry)
        self.assertNotIn("--apply", dry)
        wet = self._args("repair-from-export", "enceladus", "false", confirm_graph="enceladus", flow_weight_mode="repair")
        self.assertIn("--flow-weights", wet)
        self.assertEqual(wet[-3:], ["--confirm-graph", "enceladus", "--apply"])
        self.assertNotIn("--flow-weights", self._args("compare-graphs", "enceladus", "true", flow_weight_mode="info"))

    def test_flow_weight_mode_is_a_compare_graphs_option_strict_by_default(self):
        self.assertEqual(self.inputs["flow_weight_mode"]["default"], "strict")
        self.assertEqual(self.inputs["flow_weight_mode"]["options"], ["strict", "info", "repair"])
        self.assertEqual(self._validate("compare-graphs", "enceladus", "true", "none", flow_weight_mode="info"), 0)
        self.assertEqual(self._validate("compare-graphs", "enceladus", "true", "none", flow_weight_mode="strict"), 0)
        self.assertNotEqual(self._validate("repair-from-export", "enceladus", "true", "none", flow_weight_mode="info"), 0)  # refused elsewhere
        self.assertIn("--flow-weight-mode", self._args("compare-graphs", "enceladus", "true", flow_weight_mode="info"))
        self.assertEqual(self._args("compare-graphs", "enceladus", "true", flow_weight_mode="info")[-1], "info")
        self.assertNotIn("--flow-weight-mode", self._args("probe", "ops-scratch", "true"))

    def test_empty_graph_inputs(self):
        # dry run (the default) counts; the key must be typed twice
        self.assertEqual(self._validate("empty-graph", "enceladus", "true", "none", "enceladus"), 0)
        self.assertNotEqual(self._validate("empty-graph", "enceladus", "true", "none", ""), 0)
        self.assertNotEqual(self._validate("empty-graph", "enceladus", "true", "none", "enceladus2"), 0)
        self.assertEqual(self._validate("empty-graph", "enceladus", "false", "none", "enceladus"), 0)
        # a trial deletes what it seeds: refused together with dry_run true, allowed with dry_run false
        self.assertNotEqual(self._validate("empty-graph", "s-t83-0d-8bf8a61e", "true", "none", "s-t83-0d-8bf8a61e", "true"), 0)
        self.assertEqual(self._validate("empty-graph", "s-t83-0d-8bf8a61e", "false", "none", "s-t83-0d-8bf8a61e", "true"), 0)
        # confirm_graph and trial belong to empty-graph only, the same way vectors belongs to export-load
        for command, dry in (("probe", "true"), ("statement-run", "true"), ("export-load", "true"), ("ensure-vector-indexes", "false")):
            self.assertNotEqual(self._validate(command, "g", dry, "none", "g"), 0, command)
            self.assertNotEqual(self._validate(command, "g", dry, "none", "", "true"), 0, command)
        # injection through any new value is not a path to the shell
        self.assertNotEqual(self._validate("empty-graph", "g", "true", "none", "g;rm -rf /"), 0)
        self.assertNotEqual(self._validate("empty-graph", "g;rm", "true", "none", "g;rm"), 0)

    def test_repair_from_export_inputs_and_arguments(self):
        self.assertEqual(self._validate("repair-from-export", "enceladus", "true", "none"), 0)  # a dry run needs no confirmation
        self.assertNotEqual(self._validate("repair-from-export", "enceladus", "false", "none"), 0)  # writing needs the key typed twice
        self.assertNotEqual(self._validate("repair-from-export", "enceladus", "false", "none", "other"), 0)
        self.assertNotEqual(self._validate("repair-from-export", "enceladus", "false", "none", "enceladus"), 0)  # writing also needs the switch time
        self.assertEqual(self._validate("repair-from-export", "enceladus", "false", "none", "enceladus", switch_time="20261225T001500Z"), 0)
        self.assertNotEqual(self._validate("repair-from-export", "enceladus", "false", "none", "enceladus", switch_time="2026-12-25"), 0)
        self.assertEqual(self._validate("repair-from-export", "enceladus", "true", "none", switch_time="20261225T001500Z"), 0)  # a dry run may state it
        self.assertNotEqual(self._validate("compare-graphs", "enceladus", "true", "none", switch_time="20261225T001500Z"), 0)  # other commands refuse it
        self.assertNotEqual(self._validate("repair-from-export", "enceladus", "true", "vecf32"), 0)
        self.assertNotEqual(self._validate("repair-from-export", "enceladus", "true", "none", "", "true"), 0)
        base = ["repair-from-export", "--plane", "gamma", "--graph", "enceladus", "--evidence-sink", "function",
                "--evidence-stream", "repair-from-export/1"]
        self.assertEqual(self._args("repair-from-export", "enceladus", "true"), base)
        self.assertEqual(self._args("repair-from-export", "enceladus", "false", confirm_graph="enceladus", switch_time="20261225T001500Z"),
                         base + ["--switch-time", "20261225T001500Z", "--confirm-graph", "enceladus", "--apply"])

    def test_ensure_indexes_inputs_and_arguments(self):
        # dry run (the default) reports; false applies; the other commands' inputs are refused
        self.assertEqual(self._validate("ensure-indexes", "enceladus", "true", "none"), 0)
        self.assertEqual(self._validate("ensure-indexes", "enceladus", "false", "none"), 0)
        self.assertNotEqual(self._validate("ensure-indexes", "enceladus", "true", "vecf32"), 0)
        self.assertNotEqual(self._validate("ensure-indexes", "enceladus", "true", "none", "enceladus"), 0)
        self.assertNotEqual(self._validate("ensure-indexes", "enceladus", "true", "none", "", "true"), 0)
        self.assertNotEqual(self._validate("ensure-indexes", "bad key", "true", "none"), 0)
        self.assertEqual(self._validate("compare-graphs", "enceladus", "true", "none"), 0)
        self.assertEqual(self._args("compare-graphs", "enceladus", "true"),
                         ["compare-graphs", "--plane", "gamma", "--graph", "enceladus", "--evidence-sink", "function",
                          "--evidence-stream", "compare-graphs/1", "--flow-weight-mode", "strict"])  # strict is the input's default
        self.assertEqual(self._args("compare-graphs", "enceladus", "false"), self._args("compare-graphs", "enceladus", "true"))  # read only: no --apply
        base = ["ensure-indexes", "--plane", "gamma", "--graph", "enceladus", "--evidence-sink", "function",
                "--evidence-stream", "ensure-indexes/1"]
        self.assertEqual(self._args("ensure-indexes", "enceladus", "true"), base)
        self.assertEqual(self._args("ensure-indexes", "enceladus", "false"), base + ["--apply"])
        for command in ("probe", "export-load", "ensure-vector-indexes"):
            self.assertNotIn("--apply", self._args(command, "g", "true"))

    def test_empty_graph_arguments(self):
        g = ["empty-graph", "--plane", "gamma", "--graph", "enceladus", "--evidence-sink", "function",
             "--evidence-stream", "empty-graph/1", "--confirm-graph", "enceladus"]
        self.assertEqual(self._args("empty-graph", "enceladus", "true", "none", "enceladus"), g)  # counts only: no --apply
        self.assertEqual(self._args("empty-graph", "enceladus", "false", "none", "enceladus"), g + ["--apply"])
        t = self._args("empty-graph", "enceladus", "false", "none", "enceladus", "true")
        self.assertEqual(t, g + ["--trial"])  # a trial is not an apply
        self.assertNotIn("--apply", t)
        # the other commands never get the new flags
        for command in ("probe", "statement-run"):
            line = self._args(command, "g", "true")
            self.assertNotIn("--confirm-graph", line)
            self.assertNotIn("--trial", line)
            self.assertNotIn("--apply", line)

    def test_empty_graph_is_refused_in_validate_before_aws_credentials_are_taken(self):
        names = [st["name"] for st in self.jobs["ops"]["steps"]]
        self.assertLess(names.index("Validate inputs"), names.index("Configure AWS credentials (CloudFormation deploy role)"))
        # a real empty (dry_run false) without the key typed twice dies in that step, and so does a trial without it
        self.assertNotEqual(self._validate("empty-graph", "enceladus", "false", "none", ""), 0)
        self.assertNotEqual(self._validate("empty-graph", "enceladus", "false", "none", "other"), 0)
        self.assertNotEqual(self._validate("empty-graph", "s-t83-0d-8bf8a61e", "false", "none", "", "true"), 0)

    def test_the_input_descriptions_name_empty_graph(self):
        for name in ("graph", "dry_run", "command", "confirm_graph", "trial"):
            self.assertIn("empty-graph", self.inputs[name]["description"], name)

    def test_the_new_values_reach_the_shell_only_through_env(self):
        text = (pathlib.Path(__file__).resolve().parents[2] / ".github" / "workflows" / "graph-plane-deploy.yml").read_text()
        ops_block = text.split("\n  ops:\n", 1)[1]
        for expr in ("github.event.inputs.confirm_graph", "github.event.inputs.trial"):
            self.assertEqual(ops_block.count(expr), 1, expr)  # once, in the env block
        for step in self.jobs["ops"]["steps"]:
            self.assertNotIn("github.event.inputs", step.get("run", ""), step["name"])
            self.assertNotIn("inputs.confirm_graph", step.get("run", ""), step["name"])

    def test_the_input_checks_behave(self):
        self.assertEqual(self._validate("probe", "ops-scratch", "true", ""), 0)
        self.assertEqual(self._validate("export-load", "enceladus-trial", "true", ""), 0)
        self.assertEqual(self._validate("export-load", "enceladus-trial", "true", "none"), 0)
        self.assertNotEqual(self._validate("export-load", "enceladus-trial", "false", "none"), 0)
        self.assertEqual(self._validate("export-load", "enceladus-trial", "false", "vecf32"), 0)
        self.assertNotEqual(self._validate("export-load", "enceladus-trial", "false", ""), 0)
        self.assertNotEqual(self._validate("", "ops-scratch", "true", ""), 0)
        self.assertNotEqual(self._validate("drop", "ops-scratch", "true", ""), 0)
        self.assertNotEqual(self._validate("probe", "", "true", ""), 0)
        self.assertNotEqual(self._validate("probe", "bad graph;rm", "true", ""), 0)
        self.assertNotEqual(self._validate("probe", "x" * 65, "true", ""), 0)
        # ensure-vector-indexes WRITES and has no dry run: a true dry_run would be silently ignored, so it is refused
        self.assertNotEqual(self._validate("ensure-vector-indexes", "enceladus-trial", "true", "none"), 0)
        self.assertEqual(self._validate("ensure-vector-indexes", "enceladus-trial", "false", "none"), 0)
        self.assertNotEqual(self._validate("ensure-vector-indexes", "enceladus-trial", "false", "vecf32"), 0)
        self.assertNotEqual(self._validate("ensure-vector-indexes", "bad key", "false", "none"), 0)
        # vectors belongs to export-load only
        self.assertNotEqual(self._validate("probe", "ops-scratch", "true", "skip"), 0)
        self.assertNotEqual(self._validate("statement-run", "ops-scratch", "true", "plain"), 0)

    def test_no_new_grant_and_no_billed_resource(self):
        text = (pathlib.Path(__file__).resolve().parents[2] / ".github" / "workflows" / "graph-plane-deploy.yml").read_text()
        ops_block = text.split("\n  ops:\n", 1)[1]
        for forbidden in ("cloudformation deploy", "create-stack", "put-role-policy", "attach-role-policy", "create-function", "run-instances"):
            self.assertNotIn(forbidden, ops_block)


class WorkflowConditionTests(unittest.TestCase):
    """A job whose needs chain contains a job that can be skipped (it has an `if`) is itself skipped by the implicit
    success() unless its own `if` carries an explicit status function. That made the apply job skip on every gamma run,
    because health_gate (production only) is always skipped there (ENC-TSK-T84-0S)."""

    STATUS = ("always()", "!cancelled()", "success()", "failure()")

    def test_jobs_downstream_of_skippable_jobs_have_a_status_function(self):
        try:
            import yaml
        except ImportError:  # pragma: no cover
            self.skipTest("PyYAML not installed")
        path = pathlib.Path(__file__).resolve().parents[2] / ".github" / "workflows" / "graph-plane-deploy.yml"
        jobs = yaml.safe_load(path.read_text())["jobs"]

        def needs(name):
            n = jobs[name].get("needs", [])
            return [n] if isinstance(n, str) else list(n)

        def closure(name, seen=None):
            seen = set() if seen is None else seen
            for d in needs(name):
                if d not in seen:
                    seen.add(d)
                    closure(d, seen)
            return seen

        for name in jobs:
            if any("if" in jobs[d] for d in closure(name)):
                cond = str(jobs[name].get("if", ""))
                self.assertTrue(any(s in cond for s in self.STATUS), f"job {name} needs a skippable job but has no status function in its if")

    def test_apply_does_not_read_the_string_form_of_plan_only(self):
        try:
            import yaml
        except ImportError:  # pragma: no cover
            self.skipTest("PyYAML not installed")
        path = pathlib.Path(__file__).resolve().parents[2] / ".github" / "workflows" / "graph-plane-deploy.yml"
        apply_if = str(yaml.safe_load(path.read_text())["jobs"]["apply"]["if"])
        self.assertIn("!inputs.plan_only", apply_if)
        self.assertNotIn("github.event.inputs.plan_only", apply_if)


    def _jobs(self):
        try:
            import yaml
        except ImportError:  # pragma: no cover
            self.skipTest("PyYAML not installed")
        path = pathlib.Path(__file__).resolve().parents[2] / ".github" / "workflows" / "graph-plane-deploy.yml"
        return yaml.safe_load(path.read_text())["jobs"]

    def test_health_gate_result_is_named_by_plan_and_apply(self):
        jobs = self._jobs()
        self.assertIn("health_gate", jobs["apply"]["needs"])
        for name in ("plan", "apply"):
            cond = str(jobs[name]["if"])
            # success always passes the gate; skipped passes only on gamma; failed, cancelled and skipped-on-prod do not
            self.assertIn("needs.health_gate.result == 'success'", cond, name)
            self.assertIn("(inputs.plane == 'gamma' && needs.health_gate.result == 'skipped')", cond, name)
            self.assertNotIn("needs.health_gate.result == 'skipped')", cond.replace("(inputs.plane == 'gamma' && needs.health_gate.result == 'skipped')", ""), name)

    def test_apply_names_every_other_result(self):
        cond = str(self._jobs()["apply"]["if"])
        for part in ("!cancelled()", "needs.prepare.result == 'success'", "needs.plan.result == 'success'", "!inputs.plan_only"):
            self.assertIn(part, cond)
        # has_changes gates the EXECUTE step only: termination protection must also run when the plan shows no changes
        self.assertNotIn("has_changes", cond)

    def test_execute_step_needs_changes_and_protection_step_does_not(self):
        steps = {s.get("name", ""): s for s in self._jobs()["apply"]["steps"]}
        execute = next(v for k, v in steps.items() if k.startswith("Execute the reviewed change set"))
        self.assertIn("has_changes == 'true'", str(execute["if"]))
        protect = next(v for k, v in steps.items() if k.startswith("Termination protection on"))
        self.assertNotIn("has_changes", str(protect["if"]))
        self.assertIn("inputs.part == 'network'", str(protect["if"]))
        self.assertIn("inputs.part == 'host'", str(protect["if"]))
        self.assertIn("protect", protect["run"])
        self.assertIn("wait-stack", execute["run"])
        self.assertNotIn("stack-update-complete", execute["run"])
        self.assertNotIn("stack-create-complete", execute["run"])

    def test_prepare_refuses_production_by_manifest(self):
        steps = self._jobs()["prepare"]["steps"]
        gate = [s for s in steps if "engine-gate" in str(s.get("run", ""))]
        self.assertEqual(len(gate), 1)

    def test_no_condition_reads_the_string_form_of_an_input(self):
        def walk(node):
            if isinstance(node, dict):
                for k, v in node.items():
                    if k == "if":
                        yield str(v)
                    yield from walk(v)
            elif isinstance(node, list):
                for v in node:
                    yield from walk(v)

        for cond in walk(self._jobs()):
            self.assertNotIn("github.event.inputs", cond, cond)


class StackWaitTests(unittest.TestCase):
    def run_wait(self, statuses, es=None, **kw):
        it = iter(statuses)
        last = [statuses[-1]]
        def read():
            try:
                last[0] = next(it)
            except StopIteration:
                pass
            return last[0]
        clock = [0]
        def now():
            return clock[0]
        def sleep(n):
            clock[0] += n
        es_it = iter(es or [])
        def read_es():
            try:
                return next(es_it)
            except StopIteration:
                return "EXECUTE_COMPLETE"
        return gpd.wait_for_stack(read, read_es, sleep=sleep, now=now, log=lambda *_: None, **kw)

    def test_classify_puts_rollback_before_in_progress(self):
        for s in ("ROLLBACK_IN_PROGRESS", "ROLLBACK_COMPLETE", "CREATE_FAILED", "UPDATE_ROLLBACK_IN_PROGRESS", "DELETE_COMPLETE", "NONE"):
            self.assertEqual(gpd.classify_stack(s), "failed", s)
        for s in ("CREATE_COMPLETE", "UPDATE_COMPLETE"):
            self.assertEqual(gpd.classify_stack(s), "done", s)
        for s in ("CREATE_IN_PROGRESS", "UPDATE_IN_PROGRESS", "REVIEW_IN_PROGRESS"):
            self.assertEqual(gpd.classify_stack(s), "wait", s)

    def test_create_completes_with_no_dependence_on_change_set_type(self):
        ok, status = self.run_wait(["CREATE_IN_PROGRESS", "CREATE_IN_PROGRESS", "CREATE_COMPLETE"])
        self.assertTrue(ok)
        self.assertEqual(status, "CREATE_COMPLETE")

    def test_update_completes(self):
        ok, _ = self.run_wait(["UPDATE_IN_PROGRESS", "UPDATE_COMPLETE"])
        self.assertTrue(ok)

    def test_rollback_is_a_failure_at_once(self):
        ok, status = self.run_wait(["CREATE_IN_PROGRESS", "ROLLBACK_IN_PROGRESS", "ROLLBACK_COMPLETE"])
        self.assertFalse(ok)
        self.assertEqual(status, "ROLLBACK_IN_PROGRESS")

    def test_a_stale_complete_before_the_change_set_starts_is_not_accepted(self):
        # UPDATE_COMPLETE (the old state) is read while the change set still says AVAILABLE; then it starts and finishes
        ok, status = self.run_wait(["UPDATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_IN_PROGRESS", "UPDATE_COMPLETE"],
                                   es=["AVAILABLE", "AVAILABLE", "EXECUTE_IN_PROGRESS", "EXECUTE_COMPLETE"])
        self.assertTrue(ok)

    def test_a_complete_stack_with_an_unreadable_change_set_is_accepted_after_the_grace(self):
        ok, _ = self.run_wait(["CREATE_COMPLETE"] * 10, es=[""] * 10, grace=60, interval=20)
        self.assertTrue(ok)

    def test_the_wait_is_capped(self):
        ok, status = self.run_wait(["CREATE_IN_PROGRESS"] * 200, timeout=100, interval=20)
        self.assertFalse(ok)
        self.assertIn("timed out", status)


class EngineGateTests(unittest.TestCase):
    def gate(self, plane, manifest):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "m.json"
            p.write_text(json.dumps(manifest))
            ns_ = types.SimpleNamespace(plane=plane, manifest=str(p))
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    return gpd.engine_gate(ns_)
            except SystemExit as e:
                return e.code

    def test_prod_is_refused_while_the_manifest_says_neo4j(self):
        self.assertEqual(self.gate("prod", {"expected_graph_engine": {"prod": "neo4j", "gamma": "neo4j"}}), 1)

    def test_gamma_is_never_refused_here(self):
        self.assertEqual(self.gate("gamma", {"expected_graph_engine": {"prod": "neo4j", "gamma": "neo4j"}}), 0)

    def test_prod_is_allowed_once_the_manifest_names_falkordb(self):
        self.assertEqual(self.gate("prod", {"expected_graph_engine": {"prod": "falkordb", "gamma": "falkordb"}}), 0)

    def test_a_manifest_without_the_key_refuses_prod(self):
        self.assertEqual(self.gate("prod", {}), 1)

    def test_the_repo_manifest_refuses_prod_today(self):
        real = pathlib.Path(__file__).resolve().parents[2] / "infrastructure" / "lambda_workflow_manifest.json"
        ns_ = types.SimpleNamespace(plane="prod", manifest=str(real))
        with self.assertRaises(SystemExit) as cm, contextlib.redirect_stderr(io.StringIO()):
            gpd.engine_gate(ns_)
        self.assertEqual(cm.exception.code, 1)


if __name__ == "__main__":
    unittest.main()
