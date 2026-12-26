#!/usr/bin/env python3
"""ENC-TSK-U45-0A: count a point-in-time export of the tracker table for arc_walk_metrics.

Reads local files only; it makes no AWS call. Input is the data directory of a DynamoDB
export in DYNAMODB_JSON format (*.json.gz, one {"Item": {...}} per line).

  seed     write the state row the function reads (put-item JSON)
  compare  count an export again and compare it with a state row the function wrote

Counting and the row's shape come from the function's own module, so they cannot drift from it.
"""
from __future__ import annotations

import argparse
import glob
import gzip
import json
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "backend", "lambda", "arc_walk_metrics"))
import lambda_function as fn  # noqa: E402


def load_records(export_dir):
    paths = sorted(glob.glob(os.path.join(export_dir, "**", "*.json.gz"), recursive=True))
    if not paths:
        raise SystemExit(f"no *.json.gz under {export_dir}")
    records = []
    for path in paths:
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            records.extend(fn._deser_records([json.loads(line)["Item"] for line in handle if line.strip()]))
    return records


def policy_for_factory(manual_projects):
    return lambda pid: "manual" if pid in manual_projects else fn.DEFAULT_DEPLOY_POLICY


def markers_outside_record_types(records, upto):
    """Events on items the incremental read never queries: they are in the seed and would never grow."""
    found = {}
    for rec in records:
        if rec.get("record_type") in fn.RECORD_TYPES:
            continue
        c = fn.parse_history_arc_walk_counts(rec.get("history") or [], upto=upto)
        n = sum(c["auto_advances_by_gate_class"].values()) + c["opt_out_latch"] + c["opt_out_clear"]
        if n:
            key = rec.get("record_type") or "(none)"
            found[key] = found.get(key, 0) + n
    return found


def count(records, watermark, now, manual_projects, expected_items=None):
    if expected_items is not None and len(records) != expected_items:
        raise SystemExit(f"read {len(records)} items, the export manifest says {expected_items}")
    agg = fn.aggregate(records, policy_for_factory(manual_projects), upto=watermark)
    return agg, fn._build_state(records, agg, watermark, now)


def state_item(state, now):
    body = json.dumps(state, separators=(",", ":"), sort_keys=True)
    if len(body) > 350_000:
        raise SystemExit(f"state is {len(body)} bytes, over the function's 350000 limit")
    return {"project_id": {"S": fn.STATE_KEY}, "state_json": {"S": body},
            "updated_at": {"S": now.strftime("%Y-%m-%dT%H:%M:%SZ")}}


def differences(counted, written):
    """What differs between an offline count and the function's row (empty = equal)."""
    out = []
    if counted["counters"] != written["counters"]:
        out.append(f"counters: offline {counted['counters']} row {written['counters']}")
    for name in ("optout_ids", "candidates"):
        a, b = counted[name], written[name]
        if a == b:
            continue
        only_a = sorted(set(a) - set(b))
        only_b = sorted(set(b) - set(a))
        changed = sorted(k for k in set(a) & set(b) if isinstance(a, dict) and a[k] != b[k])
        out.append(f"{name}: offline only {only_a} row only {only_b} changed {changed}")
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("seed", "compare"):
        p = sub.add_parser(name)
        p.add_argument("export_dir")
        p.add_argument("--manual-project", action="append", default=[],
                       help="project whose deploy_policy is manual (report figures only)")
        p.add_argument("--expected-items", type=int, help="itemCount from the export's manifest-summary.json")
    sub.choices["seed"].add_argument("--export-time", required=True, help="the export's ExportTime, ISO-8601")
    sub.choices["seed"].add_argument("--out", required=True, help="put-item JSON to write")
    sub.choices["compare"].add_argument("--row", required=True, help="output of get-item on the state row")
    args = ap.parse_args(argv)

    now = datetime.now(timezone.utc)
    if args.cmd == "seed":
        export_time = fn._parse_ts(args.export_time)
        if export_time is None:
            raise SystemExit("--export-time is not ISO-8601")
        # Same settle margin as a run: what is newer than this is counted by the first run.
        watermark = export_time - timedelta(seconds=fn._env_int("ARC_WALK_SETTLE_SECONDS", 120))
    else:
        with open(args.row, encoding="utf-8") as handle:
            written = json.loads(json.load(handle)["Item"]["state_json"]["S"])
        watermark = fn._parse_ts(written["watermark"])

    records = load_records(args.export_dir)
    agg, state = count(records, watermark, now, set(args.manual_project), args.expected_items)
    report = {"watermark": state["watermark"], **{k: agg[k] for k in (
        "records_scanned", "tasks_scanned", "auto_advances_by_gate_class", "opt_out_latch_events",
        "opt_out_clear_events", "opt_out_latched_records", "convergence_backlog_records",
        "convergence_gates_short")}, "events_outside_record_types": markers_outside_record_types(records, watermark)}
    print(json.dumps(report, indent=2))

    if args.cmd == "seed":
        item = state_item(state, now)
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump(item, handle)
        print(f"wrote {args.out} ({len(item['state_json']['S'])} bytes of state)")
        return 0
    found = differences(state, written)
    print("EQUAL" if not found else "DIFFERENT\n" + "\n".join(found))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
