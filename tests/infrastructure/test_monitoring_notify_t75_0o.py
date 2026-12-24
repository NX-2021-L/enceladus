"""ENC-TSK-T75-0O / T75-0Q: production alarms that notify, without a flood, and to a topic that delivers.

Every production alarm of 05-monitoring takes its action from the template itself: the topic coordination-dead-letter of the
plane (defined in 01-data.yaml: one confirmed mail subscription, NO filter policy), built from region and account. The
parameter SnsTopicArn is only an override. It is NEVER devops-feed-alerts (ENC-ISS-A01: its mail subscription filters on
message attributes, CloudWatch alarm messages carry none, SNS drops them silently) and never enceladus-deploy-alerts (a
topic that has never existed). error-rate is sustained (3 of 3); the graph-sync dead-letter queue has an alarm of its own
(production only); the unguarded codesize alarm is gone; gamma has no alarm that notifies anybody. The monitoring workflow
passes only EnvironmentSuffix (no topic step, no resolver tool, no file under envs/).
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import cfn_env_resolver as r  # noqa: E402

TEMPLATE = ROOT / "infrastructure" / "cloudformation" / "05-monitoring.yaml"
WORKFLOW = ROOT / ".github" / "workflows" / "cloudformation-monitoring-stack-deploy.yml"
TOPIC_NAME = "coordination-dead-letter"
OVERRIDE = "arn:aws:sns:us-west-2:123456789012:some-other-topic"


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


def _alarms(suffix, topic=""):
    return {k: v[1] for k, v in _render(suffix, topic).items() if v[0] == "AWS::CloudWatch::Alarm"}


class MonitoringNotifyTest(unittest.TestCase):
    def test_error_rate_needs_three_of_three(self):
        props = _render("")["LambdaErrorRateAlarm"][1]
        self.assertEqual((props["EvaluationPeriods"], props["DatapointsToAlarm"], props["Period"]), (3, 3, 300))

    def test_dlq_alarm_production_only(self):
        p = _render("")
        props = p["GraphSyncDlqMessagesAlarm"][1]
        self.assertEqual(props["AlarmName"], "enceladus-prod-graph-sync-dlq-messages")
        self.assertEqual(props["Dimensions"], [{"Name": "QueueName", "Value": "devops-graph-sync-dlq.fifo"}])
        self.assertNotIn("GraphSyncDlqMessagesAlarm", _render("-gamma"))

    def test_codesize_alarm_gone_everywhere(self):
        self.assertNotIn("CodeSizeMinimumAlarm", _render(""))
        self.assertNotIn("CodeSizeMinimumAlarm", _render("-gamma"))

    def test_every_production_alarm_has_exactly_the_one_default_action(self):
        alarms = _alarms("")
        self.assertEqual(len(alarms), 14)
        want = [f"arn:aws:sns:us-west-2:{r.DEFAULT_ACCOUNT_ID}:{TOPIC_NAME}"]
        for name, props in alarms.items():
            self.assertEqual(props.get("AlarmActions"), want, name)

    def test_no_production_alarm_points_at_a_topic_that_drops_or_does_not_exist(self):
        for name, props in _alarms("").items():
            joined = " ".join(props.get("AlarmActions") or [])
            self.assertNotIn("devops-feed-alerts", joined, name)
            self.assertNotIn("enceladus-deploy-alerts", joined, name)

    def test_gamma_has_no_alarm_that_notifies_anybody(self):
        for name, props in _alarms("-gamma").items():
            self.assertFalse(props.get("AlarmActions"), name)

    def test_the_parameter_still_overrides(self):
        for name, props in _alarms("", OVERRIDE).items():
            self.assertEqual(props.get("AlarmActions"), [OVERRIDE], name)

    def test_template_never_names_the_dropping_topic_as_an_action(self):
        text = TEMPLATE.read_text()
        self.assertNotIn(":devops-feed-alerts\"", text)
        self.assertNotIn(":enceladus-deploy-alerts\"", text)

    def test_workflow_passes_only_the_environment_suffix(self):
        w = WORKFLOW.read_text()
        self.assertNotIn("SnsTopicArn", w)
        self.assertNotIn("resolve_monitoring_alarm_topic", w)
        self.assertNotIn("envs/", w)


if __name__ == "__main__":
    unittest.main()
