"""ENC-TSK-U45-0A: the offline seed tool against export-shaped files."""
import gzip
import json
import os
import sys
from datetime import datetime, timedelta, timezone

import pytest

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_HERE, "..", "..", "..", "tools"))
import arc_walk_seed as seed  # noqa: E402

ADV = "[ARC-WALKER][AUTO-ADVANCE] a -> b (gate_class=mechanical, trigger=sync)"
T = "2026-12-20T12:00:00Z"


def _item(rid, record_type="task", status="open", history=(), **extra):
    item = {"project_id": {"S": "enceladus"}, "record_id": {"S": rid}, "record_type": {"S": record_type},
            "status": {"S": status}, "updated_at": {"S": T},
            "history": {"L": [{"M": {"description": {"S": d}, "timestamp": {"S": ts}}} for d, ts in history]}}
    item.update(extra)
    return item


def _export(tmp_path, items):
    data = tmp_path / "AWSDynamoDB" / "x" / "data"
    data.mkdir(parents=True)
    with gzip.open(data / "part.json.gz", "wt", encoding="utf-8") as handle:
        handle.writelines(json.dumps({"Item": i}) + "\n" for i in items)
    return str(tmp_path)


ITEMS = [
    _item("task#T-1", status="merged-main", history=[(ADV, T), (ADV, "2026-12-20T13:00:00Z")]),
    _item("task#T-2", auto_walk_opt_out={"BOOL": True}, history=[("[ARC-WALKER][OPT-OUT-LATCH] x", T)]),
    _item("rel#1", record_type="relationship", history=[(ADV, T)]),
]


def test_seed_then_compare_is_equal(tmp_path, capsys):
    export = _export(tmp_path, ITEMS)
    out = tmp_path / "row.json"
    assert seed.main(["seed", export, "--export-time", "2026-12-20T12:30:00+00:00",
                      "--expected-items", "3", "--out", str(out)]) == 0
    row = json.loads(out.read_text())
    state = json.loads(row["state_json"]["S"])
    assert row["project_id"]["S"] == "__arc_walk_metrics__"
    assert state["watermark"] == "2026-12-20T12:28:00Z"
    assert state["counters"]["auto_advances_by_gate_class"] == {"mechanical": 2}  # the 13:00 one waits
    assert state["counters"]["opt_out_latch"] == 1
    assert state["optout_ids"] == ["enceladus#task#T-2"]
    assert list(state["candidates"]) == ["enceladus#task#T-1"]
    assert '"relationship": 1' in capsys.readouterr().out
    (tmp_path / "get.json").write_text(json.dumps({"Item": row}))
    assert seed.main(["compare", export, "--row", str(tmp_path / "get.json")]) == 0
    assert "EQUAL" in capsys.readouterr().out


def test_compare_names_what_differs(tmp_path, capsys):
    export = _export(tmp_path, ITEMS)
    out = tmp_path / "row.json"
    seed.main(["seed", export, "--export-time", "2026-12-20T12:30:00Z", "--out", str(out)])
    row = json.loads(out.read_text())
    state = json.loads(row["state_json"]["S"])
    state["counters"]["opt_out_latch"] = 7
    state["optout_ids"] = []
    row["state_json"]["S"] = json.dumps(state)
    (tmp_path / "get.json").write_text(json.dumps({"Item": row}))
    assert seed.main(["compare", export, "--row", str(tmp_path / "get.json")]) == 1
    printed = capsys.readouterr().out
    assert "DIFFERENT" in printed and "counters" in printed and "enceladus#task#T-2" in printed


def test_item_count_mismatch_stops(tmp_path):
    export = _export(tmp_path, ITEMS)
    with pytest.raises(SystemExit, match="manifest says 4"):
        seed.main(["seed", export, "--export-time", T, "--expected-items", "4", "--out", str(tmp_path / "r")])
