"""ENC-TSK-T66-0A guard 6: every consumer of the tracker table's stream ignores a delivery-lease item.

A lease is one item in the tracker table, so it reaches the table's stream. Each consumer is checked
here, from the code and the deployed filters, so a new consumer or a changed filter fails this test
until it has been read.

  feed, graph (SQS)      the event source mapping drops write_kind=marker (02-compute.yaml)
  graph (gamma stream)   GraphSyncTrackerStreamTrigger, the same marker filter
  search index           search_index_core.SKIP_RECORD_TYPES holds delivery_lease
  governance audit       the item carries a known write_source channel, so no anomaly is raised
  convergence telemetry  fans out only OPEN_TAXONOMY_FIELDS; the lease item has none, so zero messages
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
LAMBDA = REPO / "backend" / "lambda"
sys.path.insert(0, str(LAMBDA / "shared_layer" / "python"))
sys.path.insert(0, str(LAMBDA / "shared_layer"))

from enceladus_shared import delivery_lease as dl  # noqa: E402
from test_delivery_lease import FakeDdb  # noqa: E402

COMPUTE = (REPO / "infrastructure" / "cloudformation" / "02-compute.yaml").read_text(encoding="utf-8")
NOW = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)

#: Every resource in 02-compute.yaml that reads the tracker table's stream, and how it is handled.
#: A new one fails test_the_set_of_tracker_stream_consumers_is_the_one_this_test_covers.
CONSUMERS = {
    "GraphSyncTrackerStreamTrigger": "marker filter on the mapping",
    "SearchIndexTrackerStreamTrigger": "indexer skips delivery_lease",
    "TrackerToGovernanceAuditPipe": "audit sees a known write_source channel",
    "TrackerToConvergenceTelemetryPipe": "fan-out finds no taxonomy field",
    "TrackerToFeedPipe": "feed queue mapping drops write_kind=marker",
    "TrackerToGraphPipe": "graph queue mapping drops write_kind=marker",
    "TrackerToSearchIndexPipe": "indexer skips delivery_lease",
    "GovernanceAuditStreamTrigger": "audit sees a known write_source channel",
}


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _lease_image(*, revoked: bool = False) -> dict:
    ddb = FakeDdb()
    dl.grant(ddb, "tracker", project_id="enceladus", repo="NX-2021-L/enceladus", session_id="ENC-SES-AAA",
             escalation_id="ENC-ESC-1", granted_by="io@example.test", approved_at=NOW, now=NOW,
             write_source={"channel": "mutation_api", "provider": "delivery_lease_apply"})
    if revoked:
        dl.revoke(ddb, "tracker", project_id="enceladus", repo="NX-2021-L/enceladus", revoked_by="io@example.test",
                  now=NOW + timedelta(hours=1), write_source={"channel": "mutation_api", "provider": "delivery_lease_revoke"})
    return next(iter(ddb.items.values()))


def _resources():
    out, cur = {}, None
    for line in COMPUTE.split("\n"):
        m = re.match(r"^  ([A-Za-z0-9]+):\s*$", line)
        if m:
            cur = m.group(1)
            out[cur] = []
        if cur:
            out[cur].append(line)
    return {k: "\n".join(v) for k, v in out.items()}


class TrackerStreamConsumerSetTests(unittest.TestCase):
    def test_the_set_of_tracker_stream_consumers_is_the_one_this_test_covers(self):
        found = {
            name for name, body in _resources().items()
            if "TrackerStreamArn" in body and ("AWS::Lambda::EventSourceMapping" in body or "AWS::Pipes::Pipe" in body)
            and name not in ("GraphSyncRole", "OpenSearchIndexerRole")
        }
        self.assertEqual(found, set(CONSUMERS), "a consumer of the tracker stream was added or removed: read it, then update CONSUMERS")


class QueueFilterTests(unittest.TestCase):
    def _filters(self, resource: str):
        body = _resources()[resource]
        return re.findall(r"Pattern: '([^']+)'", body)

    def test_the_feed_and_graph_queue_mappings_drop_write_kind_marker(self):
        for resource in ("FeedPublisherSqsTrigger", "GraphSyncSqsTrigger", "GraphSyncTrackerStreamTrigger"):
            patterns = self._filters(resource)
            self.assertTrue(patterns, resource)
            insert_modify = [json.loads(p) for p in patterns if "REMOVE" not in p]
            for pattern in insert_modify:
                node = pattern.get("body", pattern)
                kinds = node["dynamodb"]["NewImage"]["write_kind"]["S"]
                # each INSERT/MODIFY pattern admits "anything but marker" or "no write_kind"; none admits a marker
                self.assertTrue(kinds == [{"anything-but": ["marker"]}] or kinds == [{"exists": False}], (resource, kinds))

    def test_the_lease_item_is_a_marker_write_so_those_mappings_drop_it(self):
        for revoked in (False, True):
            self.assertEqual(_lease_image(revoked=revoked)["write_kind"], {"S": "marker"})

    def test_a_removal_of_a_lease_does_not_happen_in_code(self):
        text = (LAMBDA / "shared_layer" / "python" / "enceladus_shared" / "delivery_lease.py").read_text(encoding="utf-8")
        self.assertNotIn("delete_item", text)


class SearchIndexTests(unittest.TestCase):
    def test_the_indexer_skips_delivery_lease_in_every_path(self):
        core = _load("search_index_core_t66", LAMBDA / "opensearch_indexer" / "search_index_core.py")
        self.assertIn("delivery_lease", core.SKIP_RECORD_TYPES)
        record = {k: list(v.values())[0] for k, v in _lease_image().items() if not isinstance(list(v.values())[0], dict)}
        record["project_id"], record["record_id"], record["record_type"] = "enceladus", "delivery-lease#nx-2021-l/enceladus", "delivery_lease"
        self.assertIsNone(core.build_index_action(record, "write-alias"))


class GovernanceAuditTests(unittest.TestCase):
    def test_the_audit_raises_no_anomaly_for_a_grant_or_a_revoke(self):
        audit = _load("governance_audit_t66", LAMBDA / "governance_audit" / "lambda_function.py")
        for revoked in (False, True):
            image = {k: (v.get("S") if "S" in v else v) for k, v in _lease_image(revoked=revoked).items()}
            ws = _lease_image(revoked=revoked)["write_source"]["M"]
            image["write_source"] = {k: v["S"] for k, v in ws.items()}
            self.assertIsNone(audit._check_write_source(image), image["write_source"])

    def test_the_audit_does_flag_a_lease_written_with_no_write_source(self):
        audit = _load("governance_audit_t66b", LAMBDA / "governance_audit" / "lambda_function.py")
        self.assertIsNotNone(audit._check_write_source({"record_type": "delivery_lease"}))  # the stamp is what keeps it quiet


class ConvergenceTelemetryTests(unittest.TestCase):
    def test_a_lease_item_fans_out_nothing(self):
        sys.path.insert(0, str(LAMBDA / "convergence_telemetry"))
        try:
            conv = _load("convergence_telemetry_t66", LAMBDA / "convergence_telemetry" / "lambda_function.py")
        finally:
            sys.path.remove(str(LAMBDA / "convergence_telemetry"))
        plain = {k: list(v.values())[0] for k, v in _lease_image().items() if not isinstance(list(v.values())[0], dict)}
        plain["project_id"], plain["record_id"], plain["record_type"] = "enceladus", "delivery-lease#nx-2021-l/enceladus", "delivery_lease"
        self.assertEqual(conv._fanout_messages(plain), [])
        self.assertFalse(set(conv.OPEN_TAXONOMY_FIELDS) & set(plain), "the lease item carries a taxonomy field")


if __name__ == "__main__":
    unittest.main()
