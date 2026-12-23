"""Tests for tools/production_freeze.py (DOC-40D13241DF46 section 6)."""
from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tools import production_freeze as pf  # noqa: E402

PROMOTE = "auto/promote-v4main-to-main-abcd1234"


def marker(state: str) -> str:
    return json.dumps({"state": state, "governed_by": pf.DOC_ID})


class PromoteRule(unittest.TestCase):
    def frozen(self, base, head, ref=PROMOTE):
        return pf.decide_promote(ref, base, head)["frozen"]

    def test_both_frozen_fails(self):
        self.assertTrue(self.frozen(marker("frozen"), marker("frozen")))

    def test_promote_that_first_carries_frozen_passes(self):
        self.assertFalse(self.frozen(marker("open"), marker("frozen")))
        self.assertFalse(self.frozen(None, marker("frozen")))

    def test_cutover_promote_with_open_head_passes_on_frozen_base(self):
        self.assertFalse(self.frozen(marker("frozen"), marker("open")))

    def test_open_open_passes(self):
        self.assertFalse(self.frozen(marker("open"), marker("open")))

    def test_missing_files_mean_open(self):
        self.assertFalse(self.frozen(None, None))
        self.assertFalse(self.frozen(marker("frozen"), None))  # head lost the marker: opens
        self.assertFalse(self.frozen(None, marker("open")))

    def test_malformed_on_frozen_base_fails_closed(self):
        self.assertTrue(self.frozen(marker("frozen"), "{not json"))
        self.assertTrue(self.frozen(marker("frozen"), json.dumps({"state": "thawed", "governed_by": pf.DOC_ID})))
        self.assertTrue(self.frozen(marker("frozen"), json.dumps({"state": "open"})))  # no governing doc
        self.assertTrue(self.frozen(marker("frozen"), "[]"))

    def test_malformed_base_counts_as_frozen(self):
        self.assertTrue(self.frozen("garbage", marker("frozen")))
        self.assertFalse(self.frozen("garbage", marker("open")))  # a good open head repairs it

    def test_other_head_branches_are_not_touched(self):
        for ref in ("agent/ENC-TSK-1-x", "auto/sync-main-to-v4main-1", "v4/main", "hotfix/promote"):
            self.assertFalse(self.frozen(marker("frozen"), marker("frozen"), ref), ref)


class FlipRule(unittest.TestCase):
    def ok(self, base, head, body=""):
        return pf.decide_flip(base, head, body)["ok"]

    def test_unchanged_needs_no_doc(self):
        self.assertTrue(self.ok(marker("open"), marker("open")))
        self.assertTrue(self.ok(None, None))
        self.assertTrue(self.ok(None, marker("open")))
        self.assertTrue(self.ok(marker("frozen"), marker("frozen")))

    def test_flip_needs_doc_in_body(self):
        self.assertFalse(self.ok(marker("open"), marker("frozen")))
        self.assertFalse(self.ok(marker("frozen"), marker("open"), "no id here"))
        self.assertFalse(self.ok(marker("frozen"), None))  # deleting a frozen marker is a flip
        self.assertTrue(self.ok(marker("open"), marker("frozen"), f"opens the freeze per {pf.DOC_ID}"))
        self.assertTrue(self.ok(marker("frozen"), marker("open"), f"{pf.DOC_ID}"))

    def test_other_doc_id_is_not_enough(self):
        self.assertFalse(self.ok(marker("open"), marker("frozen"), "DOC-3E8A49AA7305"))

    def test_malformed_head_always_fails(self):
        self.assertFalse(self.ok(marker("open"), "oops", pf.DOC_ID))


class Cli(unittest.TestCase):
    def run_cli(self, argv):
        out = io.StringIO()
        with redirect_stdout(out):
            code = pf.main(argv)
        return code, out.getvalue()

    def test_files_and_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            base, head, body = Path(d, "b"), Path(d, "h"), Path(d, "body")
            base.write_text(marker("frozen"))
            head.write_text(marker("frozen"))
            body.write_text("x")
            args = ["promote", "--head-ref", PROMOTE, "--base-file", str(base), "--head-file", str(head)]
            self.assertEqual(self.run_cli(args)[0], 0)  # relay mode: reports, does not fail
            self.assertEqual(self.run_cli(args + ["--fail-if-frozen"])[0], 1)
            head.unlink()  # missing head = open
            self.assertEqual(self.run_cli(args + ["--fail-if-frozen"])[0], 0)
            self.assertEqual(self.run_cli(["flip", "--base-file", str(base), "--head-file", str(head),
                                           "--body-file", str(body)])[0], 1)
            body.write_text(pf.DOC_ID)
            self.assertEqual(self.run_cli(["flip", "--base-file", str(base), "--head-file", str(head),
                                           "--body-file", str(body)])[0], 0)

    def test_committed_marker_is_valid(self):
        text = (Path(__file__).resolve().parent.parent / pf.MARKER_PATH).read_text()
        self.assertIn(pf.parse_marker(text)[0], (pf.OPEN, pf.FROZEN))


class MarkerPathIsNotDeployable(unittest.TestCase):
    """The marker must never start a Gen2 run or trip the promote preflight (ENC-ISS-927)."""

    def test_not_a_deployable_prefix(self):
        from tools.promote_preflight import DEPLOYABLE_PATH_PREFIXES
        self.assertFalse(pf.MARKER_PATH.startswith(DEPLOYABLE_PATH_PREFIXES))

    def test_not_cross_cutting_or_extra_source(self):
        from tools import compute_affected_targets as cat
        for pat in cat.CROSS_CUTTING_PATTERNS:
            self.assertIsNone(pat.search(pf.MARKER_PATH), pat.pattern)
        self.assertIsNone(cat.LAMBDA_DIR_RE.match(pf.MARKER_PATH))

    def test_not_in_any_workflow_push_paths(self):
        import fnmatch
        import yaml
        root = Path(__file__).resolve().parent.parent / ".github" / "workflows"
        for wf in sorted(root.glob("*.yml")):
            doc = yaml.safe_load(wf.read_text())
            on = doc.get("on", doc.get(True)) or {}
            push = on.get("push") if isinstance(on, dict) else None
            for pattern in (push or {}).get("paths", []) or []:
                glob = pattern.replace("**", "*")
                self.assertFalse(fnmatch.fnmatch(pf.MARKER_PATH, glob), f"{wf.name}: {pattern}")


if __name__ == "__main__":
    unittest.main()
