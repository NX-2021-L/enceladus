import tempfile
import unittest
from pathlib import Path

import resolve_monitoring_alarm_topic as t

R, A = "us-west-2", "356364570033"


class ResolveTopicTests(unittest.TestCase):
    def test_empty_name_passes_empty(self):
        self.assertEqual(t.resolve_arn('monitoring_alarm_topic: ""\n', R, A), "")

    def test_name_builds_arn(self):
        self.assertEqual(t.resolve_arn('x: 1\nmonitoring_alarm_topic: "devops-feed-alerts"  # topic\n', R, A),
                         f"arn:aws:sns:{R}:{A}:devops-feed-alerts")

    def test_unquoted_name(self):
        self.assertEqual(t.resolve_arn("monitoring_alarm_topic: devops-feed-alerts\n", R, A),
                         f"arn:aws:sns:{R}:{A}:devops-feed-alerts")

    def test_missing_key_fails(self):
        with self.assertRaises(t.TopicError):
            t.resolve_arn("graph_engine_stage: neo4j\n", R, A)

    def test_duplicate_key_fails(self):
        with self.assertRaises(t.TopicError):
            t.resolve_arn('monitoring_alarm_topic: ""\nmonitoring_alarm_topic: "a"\n', R, A)

    def test_arn_value_fails(self):
        with self.assertRaises(t.TopicError):
            t.resolve_arn('monitoring_alarm_topic: "arn:aws:sns:us-west-2:356364570033:devops-feed-alerts"\n', R, A)

    def test_bad_characters_fail(self):
        for bad in ("a b", "a/b", "a;b", "a$(x)", "a.b", "../x"):
            with self.assertRaises(t.TopicError, msg=bad):
                t.resolve_arn(f'monitoring_alarm_topic: "{bad}"\n', R, A)

    def test_too_long_fails(self):
        with self.assertRaises(t.TopicError):
            t.resolve_arn('monitoring_alarm_topic: "%s"\n' % ("a" * 257), R, A)

    def test_bad_region_or_account_fail(self):
        with self.assertRaises(t.TopicError):
            t.resolve_arn('monitoring_alarm_topic: "x"\n', "us west", A)
        with self.assertRaises(t.TopicError):
            t.resolve_arn('monitoring_alarm_topic: "x"\n', R, "123")

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "e.yaml"
            f.write_text('monitoring_alarm_topic: "t"\n')
            self.assertEqual(t.main(["--env-file", str(f), "--region", R, "--account", A]), 0)
            f.write_text("a: 1\n")
            self.assertEqual(t.main(["--env-file", str(f), "--region", R, "--account", A]), 1)


class RealEnvFilesTests(unittest.TestCase):
    ROOT = Path(__file__).resolve().parents[1]

    def test_gamma_is_silent_and_prod_names_the_feed_alerts_topic(self):
        g = (self.ROOT / "envs" / "gamma.yaml").read_text()
        p = (self.ROOT / "envs" / "prod.yaml").read_text()
        self.assertEqual(t.resolve_arn(g, R, A), "")
        self.assertEqual(t.resolve_arn(p, R, A), f"arn:aws:sns:{R}:{A}:devops-feed-alerts")


if __name__ == "__main__":
    unittest.main()
