#!/usr/bin/env python3
"""ENC-TSK-V41-0D: the graph host boots a pinned machine image, and the engine is given a memory limit."""
import json
import os
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from test_graph_plane_deploy import IMG, SHA, gpd, ns, run  # noqa: E402
from test_heavy_gate_v41_0a import RESULT, event, load  # noqa: E402

HERE = pathlib.Path(__file__).resolve().parent
PIN = json.loads((HERE / "host-image-pin.json").read_text())["planes"]["gamma"]["ami_id"]


def host(**kw):
    return ns(part="host", engine_image_tag="6.0.3", image_sha256=SHA, expected_image_id=IMG, asset_name="e.tar.gz", **kw)


class HostImage(unittest.TestCase):
    def test_a_host_deploy_names_the_pinned_image(self):
        rc, out = run(gpd.params, host())
        self.assertEqual(rc, 0)
        self.assertIn("AmiId=" + PIN, out.splitlines())

    def test_another_image_than_the_pin_is_refused(self):
        with self.assertRaises(SystemExit):
            run(gpd.params, host(ami_id="ami-0123456789abcdef0"))

    def test_a_plane_without_a_pin_needs_the_image_named(self):
        with self.assertRaises(SystemExit):
            run(gpd.params, host(plane="prod"))
        _, out = run(gpd.params, host(plane="prod", ami_id="ami-0123456789abcdef0"))
        self.assertIn("AmiId=ami-0123456789abcdef0", out.splitlines())

    def test_the_template_never_resolves_an_image_by_itself(self):
        text = (HERE / "graph-host.yaml").read_text()
        self.assertNotIn("resolve:ssm", text)
        self.assertNotIn("ami-amazon-linux-latest", text)
        self.assertIn("ImageId: !Ref AmiId", text)


class Redis:
    def __init__(self, have=b"0", fail=False):
        self.have, self.fail, self.calls = have, fail, []

    def ping(self):
        return True

    def execute_command(self, *command):
        if self.fail:
            raise OSError("unreachable")
        self.calls.append(command)
        if command[:2] == ("CONFIG", "GET"):
            return [b"maxmemory", self.have]
        return b"OK"


class MemoryLimit(unittest.TestCase):
    def handler(self, redis, limit="1073741824"):
        os.environ["ENGINE_MAXMEMORY_BYTES"] = limit
        self.addCleanup(os.environ.pop, "ENGINE_MAXMEMORY_BYTES", None)
        namespace, _ = load(lambda q: RESULT)
        namespace["_state"]["db"].connection = redis
        return namespace["handler"]

    def test_an_unlimited_engine_is_given_the_limit_and_evicts_nothing(self):
        redis = Redis()
        self.assertIn("rows", self.handler(redis)(event(False), None))
        self.assertIn(("CONFIG", "SET", "maxmemory-policy", "noeviction"), redis.calls)
        self.assertIn(("CONFIG", "SET", "maxmemory", "1073741824"), redis.calls)

    def test_the_limit_is_read_at_most_once_a_minute(self):
        redis = Redis(have=b"1073741824")
        handler = self.handler(redis)
        handler(event(False), None)
        handler(event(False), None)
        self.assertEqual(redis.calls, [("CONFIG", "GET", "maxmemory")])

    def test_zero_leaves_the_engine_alone(self):
        redis = Redis()
        self.handler(redis, "0")(event(False), None)
        self.assertEqual(redis.calls, [])

    def test_a_failure_to_set_the_limit_does_not_fail_the_read(self):
        self.assertIn("rows", self.handler(Redis(fail=True))(event(False), None))


if __name__ == "__main__":
    unittest.main()
