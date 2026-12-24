"""ENC-PLN-110 E-B1: the io-only acknowledge input for destructive removals in assert_apply_delta.

Both positions: default off is fail-closed exactly as before; on allows only confirmed destructive removals.
"""
import unittest

from tools import assert_apply_delta as a

DESTROY = [{"logical_id": "X", "physical_id": "x", "deletion_policy": "Delete"}]
COLLISION = [{"logical_id": "Y", "type": "AWS::SQS::Queue", "name": "q"}]


class AckTests(unittest.TestCase):
    def test_default_off_destructive_fails(self):
        self.assertEqual(a.exit_code(DESTROY, [], [], fail_on_delta=True), 1)

    def test_ack_on_destructive_passes(self):
        self.assertEqual(a.exit_code(DESTROY, [], [], fail_on_delta=True, acknowledge_destructive=True), 0)

    def test_ack_on_collision_still_fails(self):
        self.assertEqual(a.exit_code(DESTROY, COLLISION, [], fail_on_delta=True, acknowledge_destructive=True), 1)
        self.assertEqual(a.exit_code([], COLLISION, [], fail_on_delta=True, acknowledge_destructive=True), 1)

    def test_ack_on_inconclusive_control_still_indeterminate(self):
        self.assertEqual(a.exit_code(DESTROY, [], ["iam"], fail_on_delta=True, acknowledge_destructive=True), 2)

    def test_no_findings_passes_both_ways(self):
        self.assertEqual(a.exit_code([], [], [], fail_on_delta=True), 0)
        self.assertEqual(a.exit_code([], [], [], fail_on_delta=True, acknowledge_destructive=True), 0)

    def test_without_fail_on_delta_unchanged(self):
        self.assertEqual(a.exit_code(DESTROY, [], [], fail_on_delta=False), 0)
        self.assertEqual(a.exit_code(DESTROY, [], ["iam"], fail_on_delta=False), 2)


if __name__ == "__main__":
    unittest.main()
