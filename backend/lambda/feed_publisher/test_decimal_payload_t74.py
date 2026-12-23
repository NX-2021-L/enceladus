"""ENC-TSK-T74: a DynamoDB Decimal in a lesson/plan payload must not fail the feed write.

Before the fix every gamma sweep died in generate_mobile_feeds with 'Object of type Decimal is not JSON
serializable', so no snapshot was saved and every run re-read the whole tracker (mode=full forever).
"""
import json
import os
import sys
import tempfile
from decimal import Decimal
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(__file__))
import feed_utils  # noqa: E402


def test_dumps_minified_renders_decimal_and_sets():
    payload = {"generated_at": "2026-12-23T00:00:00Z", "plans": [{"version_seq": Decimal("60"), "w": Decimal("1.5"), "s": {"b", "a"}}]}
    out = json.loads(feed_utils.dumps_minified(payload))
    assert out["plans"][0] == {"version_seq": 60, "w": 1.5, "s": ["a", "b"]}
    assert feed_utils.dumps_minified(payload).startswith('{"generated_at":')


@pytest.mark.parametrize("minify", [True, False])
def test_write_json_accepts_decimal(minify):
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "plans.json"
        feed_utils.write_json(p, {"generated_at": "x", "plans": [{"n": Decimal("3")}]}, minify=minify)
        assert json.loads(p.read_text())["plans"][0]["n"] == 3


def test_unknown_types_still_raise():
    with pytest.raises(TypeError):
        feed_utils.dumps_minified({"generated_at": "x", "k": object()})
