#!/usr/bin/env python3
"""ENC-TSK-T82-0A: the v5 baseline job (RI-4 of DOC-73FF5950DA61), read-only.

Computes the product (P) metrics over one window from governed records and
writes a JSON and a markdown result file. It only issues GETs; storing the
markdown in the docstore is a separate governed write by the caller. No
schedule, no metric, no new resource. Metrics that the records cannot support
are reported as not computed, with the missing instrument.

    python3 tools/v5_baseline/baseline.py --projects enceladus,devops \\
        --start 2026-09-25 --end 2026-12-24 --out /tmp/baseline
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

# Every field by which a task, issue, feature or plan names another record (governance data dictionary,
# tracker.<type>): a plan names its tasks in objectives_set and its feature in related_feature_id.
LINK_FIELDS = (
    "parent", "related", "related_task_ids", "related_issue_ids",
    "related_feature_ids", "related_feature_id", "subtask_ids", "objectives_set",
    "related_document_ids", "attached_documents", "primary_task", "superseded_by",
)
ORPHAN_TYPES = ("task", "issue", "feature", "plan")
ABSENCE_SECONDS = 30 * 60  # P3: a longer gap with a non-empty queue is an absence


def ts(value):
    """Parse an ISO-8601 'Z' timestamp; None when empty or malformed."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def decisions_from_escalations(records):
    """(arrival, decided_or_None) per escalation; decided = applied_at, else updated_at."""
    out = []
    for rec in records:
        arrived = ts(rec.get("created_at"))
        if not arrived:
            continue
        decided = None
        if rec.get("approved_by") or str(rec.get("status")) in ("applied", "denied", "rejected"):
            decided = ts(rec.get("applied_at")) or ts(rec.get("updated_at"))
        out.append((arrived, decided))
    return out


def is_work_unit(task):
    """A governed task closed with every acceptance criterion evidence-accepted."""
    criteria = task.get("acceptance_criteria") or []
    return (
        task.get("status") == "closed"
        and bool(criteria)
        and all(isinstance(c, dict) and c.get("evidence_acceptance") for c in criteria)
    )


def throughput(tasks, decisions, start, end):
    """P2: work units per active day (a day with at least one io decision)."""
    units = [t for t in tasks if is_work_unit(t) and start <= (ts(t.get("closed_at")) or end) < end]
    decided = [d for _, d in decisions if d and start <= d < end]
    days = {d.date() for d in decided}
    return {
        "work_units": len(units),
        "active_days": len(days),
        "theta": len(units) / len(days) if days else None,
        "decisions": len(decided),
        "decisions_per_work_unit": len(decided) / len(units) if units else None,
    }


def backlog(decisions, start, end):
    """P4: pending items at the end of each day, and the least-squares slope per day."""
    counts = []
    day = start
    while day < end:
        cut = day + timedelta(days=1)
        counts.append(sum(1 for a, d in decisions if a < cut and (d is None or d >= cut)))
        day = cut
    if len(counts) < 2:
        return {"days": len(counts), "mean_pending": None, "slope_per_day": None}
    xs = range(len(counts))
    mx, my = statistics.fmean(xs), statistics.fmean(counts)
    slope = sum((x - mx) * (y - my) for x, y in zip(xs, counts)) / sum((x - mx) ** 2 for x in xs)
    return {"days": len(counts), "mean_pending": my, "slope_per_day": slope}


def service_times(decisions, start, end):
    """P3/P5: gaps between decisions when the earlier one left a non-empty queue."""
    done = sorted((d, a) for a, d in decisions if d and start <= d < end)
    gaps = []
    for (prev, _), (cur, _) in zip(done, done[1:]):
        waiting = any(a <= prev and (d is None or d > prev) for a, d in decisions)
        gap = (cur - prev).total_seconds()
        if waiting and gap <= ABSENCE_SECONDS:
            gaps.append(gap)
    return {"n": len(gaps), "median_seconds": statistics.median(gaps) if gaps else None}


def orphan_share(records, start, end):
    """P7 proxy: records at least seven days old that name no other record."""
    eligible = [
        r for r in records
        if r.get("record_type") in ORPHAN_TYPES
        and (c := ts(r.get("created_at"))) and start <= c < end - timedelta(days=7)
    ]
    orphans = [r for r in eligible if not any(r.get(f) for f in LINK_FIELDS)]
    return {
        "eligible": len(eligible),
        "orphans": len(orphans),
        "share": len(orphans) / len(eligible) if eligible else None,
    }


NOT_COMPUTED = {
    "P1 tau": "no join from a work unit's model sessions to a native or external surface (RI-5)",
    "P6 delta": "no join from a merged change to a linked defect, revert or hotfix within 14 days (RI-2)",
}


def compute(records, start, end):
    """records: {record_type: [record, ...]} from every project in scope."""
    decisions = decisions_from_escalations(records.get("escalation", []))
    everything = [r for rows in records.values() for r in rows]
    return {
        "window": {"start": start.date().isoformat(), "end_exclusive": end.date().isoformat()},
        "record_counts": {k: len(v) for k, v in sorted(records.items())},
        "P2_throughput": throughput(records.get("task", []), decisions, start, end),
        "P4_backlog": backlog(decisions, start, end),
        "P5_service_time": service_times(decisions, start, end),
        "P7_orphan_share_proxy": orphan_share(everything, start, end),
        "not_computed": NOT_COMPUTED,
    }


def reduce_record(record):
    """Keep only what the metrics read; full records (history, worklogs) are dropped page by page."""
    out = {k: record[k] for k in ("record_type", "status", "created_at", "updated_at", "applied_at", "closed_at") if record.get(k)}
    out.update({k: True for k in ("approved_by", *LINK_FIELDS) if record.get(k)})
    criteria = record.get("acceptance_criteria")
    if criteria:
        out["acceptance_criteria"] = [{"evidence_acceptance": bool(isinstance(c, dict) and c.get("evidence_acceptance"))} for c in criteria]
    return out


def read_pages(client, project, record_type):
    """All pages of one project and type, reduced. Stops on a cursor or a page that does not move forward."""
    rows, cursors, seen, cursor = [], set(), set(), None
    while True:
        query = {"type": record_type, "page_size": 200}
        if cursor:
            query["next_cursor"] = cursor  # the list route reads next_cursor; any other name returns page 1 for ever
        status, body = client.request("GET", "tracker", f"/{project}", query=query)
        if status != 200:
            raise SystemExit(f"GET {project}/{record_type} returned {status}; no partial result")
        page = [r for r in body.get("records", []) if r.get("record_type") == record_type]
        ids = {r.get("record_id") or r.get("item_id") for r in page} - {None}
        rows += [reduce_record(r) for r in page]
        cursor = body.get("next_cursor")
        if not cursor:
            if body.get("page_truncated"):
                raise SystemExit(f"GET {project}/{record_type}: page truncated with no cursor after {len(rows)} records; no partial result")
            return rows
        if cursor in cursors or (ids and ids <= seen):
            raise SystemExit(f"GET {project}/{record_type}: the cursor does not move forward after {len(rows)} records; no partial result")
        cursors.add(cursor)
        seen |= ids


def fetch(projects, types, cache, client=None):
    """GET every record of each type through the in-repo ELR transport.

    Each finished project and type is saved in `cache`, so a stopped run goes on
    where it was. Delete the directory to read afresh.
    """
    if client is None:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "elr"))
        from elr_lib.config import get_profile
        from elr_lib.transport import InternalClient

        client = InternalClient(get_profile("internal", environment_profile_name="prod"), timeout=30)
    cache.mkdir(parents=True, exist_ok=True)
    records = {t: [] for t in types}
    for project in projects:
        for record_type in types:
            saved = cache / f"{project}__{record_type}.json"
            if saved.exists():
                rows = json.loads(saved.read_text())
            else:
                rows = read_pages(client, project, record_type)
                part = saved.with_suffix(".part")
                part.write_text(json.dumps(rows))
                part.replace(saved)
            print(f"{project} {record_type}: {len(rows)}", file=sys.stderr, flush=True)
            records[record_type] += rows
    return records


def markdown(result, projects):
    w = result["window"]
    lines = [
        f"# Baseline: product metrics {w['start']} to {w['end_exclusive']} (end excluded)",
        "",
        f"- Projects: {', '.join(projects)}.",
        f"- Records read: {result['record_counts']}.",
        "- io decisions here are escalation decisions only; GitHub approvals and pull request merges are not timed by these records.",
        "",
        "## Metrics",
        "",
    ]
    for key in ("P2_throughput", "P4_backlog", "P5_service_time", "P7_orphan_share_proxy"):
        lines.append(f"- {key}: " + ", ".join(f"{k} {round(v, 4) if isinstance(v, float) else v}" for k, v in result[key].items()))
    lines += ["", "## Not computed", ""]
    lines += [f"- {k}: {v}." for k, v in result["not_computed"].items()]
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--projects", required=True, help="comma-separated project ids")
    ap.add_argument("--start", required=True, type=date.fromisoformat)
    ap.add_argument("--end", required=True, type=date.fromisoformat, help="exclusive")
    ap.add_argument("--out", required=True, type=Path, help="directory for baseline.json and baseline.md")
    args = ap.parse_args(argv)
    start, end = (datetime(d.year, d.month, d.day, tzinfo=timezone.utc) for d in (args.start, args.end))
    if end <= start:
        ap.error("--end must be after --start")
    projects = [p for p in args.projects.split(",") if p]
    result = compute(fetch(projects, ("task", "issue", "feature", "plan", "escalation"), args.out / "cache"), start, end)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "baseline.json").write_text(json.dumps(result, indent=1) + "\n")
    (args.out / "baseline.md").write_text(markdown(result, projects))
    print(markdown(result, projects))


if __name__ == "__main__":
    main()
