"""ENC-TSK-T75-0O: production alarms that notify, without a flood.

error-rate is sustained (3 of 3 five-minute periods); the graph-sync dead-letter queue has an alarm of its own
(production only); the unguarded codesize alarm is gone; every production alarm takes its action from the SnsTopicArn
parameter; gamma renders exactly as before; the monitoring workflow resolves the topic from the plane's env file.
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import cfn_env_resolver as r  # noqa: E402

TEMPLATE = ROOT / "infrastructure" / "cloudformation" / "05-monitoring.yaml"
WORKFLOW = ROOT / ".github" / "workflows" / "cloudformation-monitoring-stack-deploy.yml"
ARN = "arn:aws:sns:us-west-2:356364570033:devops-feed-alerts"


def _render(suffix, topic=""):
    t = r.load_template(TEMPLATE)
    ctx = r.ResolveContext(r.build_params(t, {"EnvironmentSuffix": suffix, "SnsTopicArn": topic}),
                           region=r.DEFAULT_REGION, imports={})
    r.evaluate_conditions(t, ctx)
    out = {}
    for lid, res in (t.get("Resources") or {}).items():
        c = res.get("Condition")
        if c and not ctx.conditions.get(c, False):
            continue
        out[lid] = (res.get("Type"), r.resolve(res.get("Properties"), ctx))
    return out


class MonitoringNotifyTest(unittest.TestCase):
    def test_error_rate_needs_three_of_three(self):
        props = _render("")["LambdaErrorRateAlarm"][1]
        self.assertEqual((props["EvaluationPeriods"], props["DatapointsToAlarm"], props["Period"]), (3, 3, 300))

    def test_dlq_alarm_production_only_with_action(self):
        p = _render("", ARN)
        self.assertIn("GraphSyncDlqMessagesAlarm", p)
        props = p["GraphSyncDlqMessagesAlarm"][1]
        self.assertEqual(props["AlarmName"], "enceladus-prod-graph-sync-dlq-messages")
        self.assertEqual(props["Dimensions"], [{"Name": "QueueName", "Value": "devops-graph-sync-dlq.fifo"}])
        self.assertEqual(props["AlarmActions"], [ARN])
        self.assertNotIn("GraphSyncDlqMessagesAlarm", _render("-gamma"))

    def test_codesize_alarm_gone_everywhere(self):
        self.assertNotIn("CodeSizeMinimumAlarm", _render(""))
        self.assertNotIn("CodeSizeMinimumAlarm", _render("-gamma"))

    def test_every_production_alarm_takes_the_topic(self):
        p = _render("", ARN)
        alarms = {k: v[1] for k, v in p.items() if v[0] == "AWS::CloudWatch::Alarm"}
        self.assertEqual(len(alarms), 14)
        for name, props in alarms.items():
            self.assertEqual(props.get("AlarmActions"), [ARN], name)

    def test_no_topic_no_action(self):
        for suffix in ("", "-gamma"):
            for name, (typ, props) in _render(suffix).items():
                if typ == "AWS::CloudWatch::Alarm" and name != "Neo4jSnapshotFreshnessAlarm":
                    self.assertFalse(props.get("AlarmActions"), name)
        # Neo4jSnapshotFreshnessAlarm falls back to a literal topic name that does not exist in the account
        # (enceladus-deploy-alerts): it alarms into a void until a topic is set.
        self.assertEqual(_render("")["Neo4jSnapshotFreshnessAlarm"][1]["AlarmActions"],
                         ["arn:aws:sns:us-west-2:356364570033:enceladus-deploy-alerts"])

    def test_workflow_resolves_topic_from_the_env_file_and_passes_it(self):
        w = WORKFLOW.read_text()
        self.assertIn("tools/resolve_monitoring_alarm_topic.py", w)
        self.assertIn('SnsTopicArn="${ALARM_TOPIC_ARN}"', w)
        self.assertIn("envs/gamma.yaml", w)
        self.assertIn("envs/prod.yaml", w)
        self.assertNotIn("arn:aws:sns", w)


if __name__ == "__main__":
    unittest.main()
