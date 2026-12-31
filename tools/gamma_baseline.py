#!/usr/bin/env python3
"""ENC-TSK-V40-0A / ENC-PLN-117: the gamma baseline. Gamma keeps a declared data set of its own and is reset to it on demand.

Only the three gamma tables in TABLES are ever named, for reading and for writing: there is no source-table argument, so a production table
cannot be read into a baseline or written by a reset. A baseline is a local folder (it holds record content: never commit it).

Commands (every command that writes is a dry run unless --execute AND its --confirm word are given):

  snapshot      --out DIR                       read the three tables into DIR (read only)
  residue       --snapshot DIR --out FILE       list test-made rows by marker, and rows made on gamma that no rule matches (read only, local)
  declare       --snapshot DIR --exclude FILE --name N --out DIR
                                                write a baseline: the snapshot without the excluded records and their relationship rows (local)
  reset         --baseline DIR --work DIR       snapshot the live tables into DIR, then list every put, overwrite and delete;
                                                with --execute --confirm RESET-GAMMA apply them and read the tables back
  redrive       --work DIR                      list the rows a graph re-drive would touch; with --execute --confirm REDRIVE-GAMMA set one
                                                attribute on each so graph-sync projects it again (records first, then relationship rows)
  compare-graph --snapshot DIR --export DIR     compare a graph export (nodes.ndjson.gz, relationships.ndjson.gz) with the snapshot

Rows never changed by a reset: write receipts and idempotency markers (audit#, idem#) and counter rows. Id counters are left alone, so an
id is never handed out twice. Execution needs a principal that may write the gamma tables; the agent profile may not.
"""
from __future__ import annotations

import argparse
import ast
import datetime as dt
import gzip
import hashlib
import json
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

REGION = "us-west-2"
TRACKER = "devops-project-tracker-gamma"
DOCUMENTS = "documents-gamma"
RELATIONSHIPS = "enceladus-relationships-gamma"
TABLES: Dict[str, Tuple[str, ...]] = {
    TRACKER: ("project_id", "record_id"),
    DOCUMENTS: ("document_id",),
    RELATIONSHIPS: ("project_id", "record_id"),
}
RESET_WORD = "RESET-GAMMA"
REDRIVE_WORD = "REDRIVE-GAMMA"
REDRIVE_ATTR = "gamma_redrive"
SEED_DAY = "2026-06-23"
GAMMA_PREFIXES = ("ZNC", "ZVP", "ZRP")

GRAPH_SYNC = Path(__file__).resolve().parent.parent / "backend" / "lambda" / "graph_sync" / "lambda_function.py"

Item = Dict[str, Any]
Key = Tuple[str, ...]


class DirectionLockError(RuntimeError):
    """A table outside the gamma set was named."""


def lock(table: str) -> str:
    if table not in TABLES or not table.endswith("-gamma"):
        raise DirectionLockError(f"refused: {table!r} is not one of the gamma baseline tables")
    return table


def graph_sync_constant(name: str) -> Any:
    """A literal constant of graph-sync, read from its source (no import, no side effects), so the two cannot drift apart."""
    for node in ast.parse(GRAPH_SYNC.read_text()).body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            value = node.value
            if isinstance(value, ast.Call):  # frozenset({...})
                value = value.args[0]
            return ast.literal_eval(value)
    raise LookupError(f"{name} not found in {GRAPH_SYNC}")


def ignored_attrs() -> set:
    """Attributes consumers stamp on a row after a write: a difference in these alone is not a difference."""
    return set(graph_sync_constant("PROJECTION_ONLY_ATTRS")) | {REDRIVE_ATTR}


def s(item: Item, attr: str) -> str:
    value = item.get(attr) or {}
    return value.get("S") or value.get("N") or ""


def key_of(table: str, item: Item) -> Key:
    return tuple(item[a]["S"] for a in TABLES[table])


def bare(record_id: str) -> str:
    return record_id.split("#", 1)[-1]


def protected(table: str, item: Item) -> bool:
    """Write bookkeeping and counters: outside the baseline, never written or deleted."""
    first = item[TABLES[table][0]]["S"]
    rid = s(item, "record_id") or s(item, "document_id")
    return (first.startswith(("audit#", "idem#")) or s(item, "record_type") == "counter"
            or rid.startswith(("counter#", "COUNTER-", "__COUNTER__")))


# ---------------------------------------------------------------- tables <-> folders

def client(profile: Optional[str]):
    import boto3  # deferred: the unit tests need no boto3

    return boto3.Session(profile_name=profile, region_name=REGION).client("dynamodb")


def scan(db, table: str) -> List[Item]:
    items: List[Item] = []
    kwargs: Dict[str, Any] = {"TableName": lock(table), "ConsistentRead": True}
    while True:
        page = db.scan(**kwargs)
        items.extend(page.get("Items", []))
        if not page.get("LastEvaluatedKey"):
            return items
        kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]


def write_folder(out: Path, data: Dict[str, List[Item]], meta: Dict[str, Any]) -> Dict[str, Any]:
    """Write a new folder, never over an old one: one JSON line per row (protected rows are left out) and a manifest with hashes."""
    out.mkdir(parents=True, exist_ok=False)
    manifest = dict(meta, created_at=dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), tables={})
    for table in TABLES:
        rows = sorted((r for r in data[table] if not protected(table, r)), key=lambda r: key_of(table, r))
        text = "".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in rows)
        (out / f"{lock(table)}.jsonl").write_text(text)
        manifest["tables"][table] = {"rows": len(rows), "sha256": hashlib.sha256(text.encode()).hexdigest()}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1))
    return manifest


def read_folder(path: Path, kind: Optional[str] = None) -> Tuple[Dict[str, Any], Dict[str, List[Item]]]:
    manifest = json.loads((path / "manifest.json").read_text())
    if set(manifest["tables"]) != set(TABLES):
        raise DirectionLockError(f"{path}: its tables are not the gamma baseline tables: {sorted(manifest['tables'])}")
    if kind and manifest.get("kind") != kind:
        raise ValueError(f"{path}: not a {kind} folder (kind={manifest.get('kind')!r})")
    data = {}
    for table, want in manifest["tables"].items():
        text = (path / f"{table}.jsonl").read_text()
        rows = [json.loads(line) for line in text.split("\n") if line]
        if len(rows) != want["rows"] or hashlib.sha256(text.encode()).hexdigest() != want["sha256"]:
            raise ValueError(f"{path}: {table} does not match its manifest")
        data[table] = rows
    return manifest, data


def take_snapshot(db, out: Path) -> Dict[str, List[Item]]:
    write_folder(out, {t: scan(db, t) for t in TABLES}, {"kind": "snapshot"})
    return read_folder(out, "snapshot")[1]  # read back: the snapshot is proven readable before anything relies on it


# ---------------------------------------------------------------- residue and baseline

# The marker for test-made records from now on: a title that starts with [TEST or [BENCH. The other rules match what was made before it.
RESIDUE_RULES: Tuple[Tuple[str, str], ...] = (
    ("marker", r"^\[(TEST|BENCH)\b"),
    ("synthetic", r"^\[[A-Z0-9]+-SYNTH\]|^\[GAMMA SCRATCH\]"),
    ("scratch", r"^SCRATCH\b|^ZZ TEST\b|^THROWAWAY\b|\bthrowaway\b|\bscratch (record|document)\b|\bsacrificial\b"),
    ("numbered-test", r"^V\d+ (test|retest)\b|^Test data V\d+|^W\d+A-CRT-|^W\d+B-N\d+-PROOF-"),
    ("fixture", r"\bfixture\b|^\[ENC-TSK-\w+ write-reprobe scratch"),
    ("declared-test-data", r"\(test data|\bsafe to (delete|archive|ignore)\b|\bdelete after\b"),
)


def residue_rule(title: str) -> Optional[str]:
    for name, pattern in RESIDUE_RULES:
        if re.search(pattern, title or "", re.IGNORECASE):
            return name
    return None


def made_on_gamma(item: Item) -> bool:
    return s(item, "item_id").startswith(GAMMA_PREFIXES) or s(item, "created_at")[:10] > SEED_DAY


def classify(data: Dict[str, List[Item]]) -> Dict[str, List[Dict[str, str]]]:
    """``test``: a rule matched and the row was made after the seed. ``review``: made after the seed, no rule matched (a person decides)."""
    out: Dict[str, List[Dict[str, str]]] = {"test": [], "review": []}
    for table in (TRACKER, DOCUMENTS):
        for item in data[table]:
            if protected(table, item) or s(item, "record_type") == "relationship" or not made_on_gamma(item):
                continue
            rid = s(item, "document_id") or s(item, "item_id") or bare(s(item, "record_id"))
            entry = {"table": table, "id": rid, "record_type": s(item, "record_type") or "document",
                     "created": s(item, "created_at")[:10], "title": s(item, "title")[:120]}
            rule = residue_rule(s(item, "title"))
            out["test" if rule else "review"].append(dict(entry, rule=rule) if rule else entry)
    for rows in out.values():
        rows.sort(key=lambda e: (e["table"], e["id"]))
    return out


def record_ids(table: str, item: Item) -> Iterable[str]:
    return (x for x in (s(item, "document_id"), s(item, "item_id"), bare(s(item, "record_id"))) if x)


def without(data: Dict[str, List[Item]], excluded: set) -> Dict[str, List[Item]]:
    """The rows left when the excluded records and every relationship row touching one of them are gone."""
    out = {}
    for table, rows in data.items():
        kept = []
        for item in rows:
            if s(item, "record_type") == "relationship" or table == RELATIONSHIPS:
                gone = bare(s(item, "source_id")) in excluded or bare(s(item, "target_id")) in excluded
            else:
                gone = any(i in excluded for i in record_ids(table, item))
            if not gone:
                kept.append(item)
        out[table] = kept
    return out


# ---------------------------------------------------------------- diff and apply

def diff(want: Dict[str, List[Item]], have: Dict[str, List[Item]]) -> Dict[str, Dict[str, List[Key]]]:
    skip = ignored_attrs()
    strip = lambda item: {k: v for k, v in item.items() if k not in skip}
    out = {}
    for table in TABLES:
        w = {key_of(table, i): i for i in want[table] if not protected(table, i)}
        h = {key_of(table, i): i for i in have[table] if not protected(table, i)}
        out[table] = {
            "add": sorted(k for k in w if k not in h),
            "overwrite": sorted(k for k in w if k in h and strip(w[k]) != strip(h[k])),
            "delete": sorted(k for k in h if k not in w),
        }
    return out


def empty(changes: Dict[str, Dict[str, List[Key]]]) -> bool:
    return not any(keys for table in changes.values() for keys in table.values())


def summary(changes: Dict[str, Dict[str, List[Key]]]) -> str:
    return "\n".join(f"  {t}: add {len(c['add'])}, overwrite {len(c['overwrite'])}, delete {len(c['delete'])}" for t, c in changes.items())


def batch_write(db, table: str, requests: List[Dict[str, Any]], pause_s: float) -> None:
    for i in range(0, len(requests), 25):
        pending = {lock(table): requests[i:i + 25]}
        for attempt in range(1, 10):
            pending = db.batch_write_item(RequestItems=pending).get("UnprocessedItems") or {}
            if not pending:
                break
            time.sleep(min(0.05 * 2 ** attempt, 2.0))
        else:
            raise RuntimeError(f"{table}: rows still unprocessed after retries")
        time.sleep(pause_s)


def apply(db, want: Dict[str, List[Item]], changes: Dict[str, Dict[str, List[Key]]], pause_s: float) -> None:
    for table, change in changes.items():
        rows = {key_of(table, i): i for i in want[table]}
        requests = [{"DeleteRequest": {"Key": {a: {"S": v} for a, v in zip(TABLES[table], k)}}} for k in change["delete"]]
        requests += [{"PutRequest": {"Item": rows[k]}} for k in change["add"] + change["overwrite"]]
        batch_write(db, table, requests, pause_s)


def reset(db, baseline: Path, work: Path, execute: bool, pause_s: float) -> int:
    manifest, want = read_folder(baseline, "baseline")
    if not all(want[t] for t in TABLES):
        raise ValueError("the baseline has an empty table: refusing, it would empty that table")
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    have = take_snapshot(db, work / f"pre-reset-{stamp}")  # always first, dry run too
    changes = diff(want, have)
    (work / f"changes-{stamp}.json").write_text(json.dumps(changes, indent=1))
    print(f"baseline {manifest.get('name')!r} against the live gamma tables:\n{summary(changes)}")
    print(f"every key: {work / f'changes-{stamp}.json'}  snapshot: {work / f'pre-reset-{stamp}'}")
    if not execute:
        print("dry run: nothing written")
        return 0
    apply(db, want, changes, pause_s)
    left = diff(want, {t: scan(db, t) for t in TABLES})
    if not empty(left):
        (work / f"left-{stamp}.json").write_text(json.dumps(left, indent=1))
        print(f"NOT equal to the baseline after the reset:\n{summary(left)}")
        return 1
    print("tables equal the baseline. The graph is not rebuilt by this step: run redrive, then compare-graph.")
    return 0


# ---------------------------------------------------------------- graph

def redrive_rows(data: Dict[str, List[Item]]) -> List[Tuple[str, Item]]:
    """Rows graph-sync projects, records first so both ends of a relationship exist when its row arrives."""
    labels = graph_sync_constant("RECORD_TYPE_TO_LABEL")
    records, relations = [], []
    for table in (TRACKER, DOCUMENTS):
        for item in data[table]:
            if protected(table, item):
                continue
            kind = s(item, "record_type") or ("document" if table == DOCUMENTS else "")
            if kind == "relationship":
                relations.append((table, item))
            elif kind in labels:
                records.append((table, item))
    return records + relations


def redrive(db, work: Path, execute: bool, per_second: float) -> int:
    run_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    rows = redrive_rows(take_snapshot(db, work / f"pre-redrive-{run_id}"))
    relations = sum(1 for _, i in rows if s(i, "record_type") == "relationship")
    print(f"re-drive {run_id}: {len(rows) - relations} record rows, then {relations} relationship rows; "
          f"about {len(rows) / per_second / 60:.0f} min at {per_second:g} writes a second")
    if not execute:
        print("dry run: nothing written")
        return 0
    started = time.time()
    for n, (table, item) in enumerate(rows):
        if n == len(rows) - relations:
            time.sleep(60)  # let the record rows drain before their edges are asked for
        keys = TABLES[table]
        db.update_item(TableName=lock(table), Key={a: item[a] for a in keys}, UpdateExpression="SET #m = :r",
                       ConditionExpression="attribute_exists(#k)", ExpressionAttributeNames={"#m": REDRIVE_ATTR, "#k": keys[0]},
                       ExpressionAttributeValues={":r": {"S": run_id}})
        time.sleep(max(0.0, started + (n + 1) / per_second - time.time()))
    print(f"touched {len(rows)} rows in {time.time() - started:.0f} s")
    return 0


def read_export(folder: Path, name: str) -> Iterable[Dict[str, Any]]:
    with gzip.open(folder / name, "rt", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def compare_graph(data: Dict[str, List[Item]], nodes: Iterable[Dict[str, Any]], rels: Iterable[Dict[str, Any]]) -> Dict[str, List[str]]:
    """Gamma's own rows against the graph: one node per record with the row's title and status, one typed edge per live relationship row.
    Edges that graph-sync derives from record fields are not compared."""
    labels = graph_sync_constant("RECORD_TYPE_TO_LABEL")
    edge_types = graph_sync_constant("RELATIONSHIP_TYPE_TO_EDGE_LABEL")
    want_nodes, want_edges = {}, {}
    for table, item in redrive_rows(data):
        if s(item, "record_type") == "relationship":
            edge = edge_types.get(s(item, "relationship_type"))
            if edge and s(item, "status") != "archived":
                want_edges[(edge, bare(s(item, "source_id")), bare(s(item, "target_id")))] = s(item, "record_id")
        else:
            kind = s(item, "record_type") or "document"
            want_nodes[(labels[kind], bare(s(item, "record_id") or s(item, "document_id")))] = item
    have_nodes = {}
    for node in nodes:
        for label in node.get("labels") or []:
            if label in set(labels.values()) and node.get("key") is not None:
                have_nodes[(label, node["key"])] = node.get("properties") or {}
    have_edges = {(r["type"], r.get("start_key"), r.get("end_key")) for r in rels
                  if (r.get("properties") or {}).get("source_id") is not None}
    out: Dict[str, List[str]] = {k: [] for k in ("node_missing", "node_placeholder", "node_different", "node_extra",
                                                  "relationship_missing", "relationship_extra")}
    for key, item in sorted(want_nodes.items()):
        props = have_nodes.get(key)
        ident = ":".join(key)
        if props is None:
            out["node_missing"].append(ident)
        elif props.get("is_placeholder"):
            out["node_placeholder"].append(ident)
        else:
            wrong = [f for f in ("title", "status") if props.get(f) is not None and s(item, f) and
                     not s(item, f).strip().startswith(str(props[f]).strip())]
            if wrong:
                out["node_different"].append(f"{ident} ({', '.join(wrong)})")
    built = {"Generation", "Recipe", "RecipeRun"}  # projected from other stores
    out["node_extra"] = sorted(":".join(k) for k, p in have_nodes.items()
                               if k not in want_nodes and not p.get("is_placeholder") and k[0] not in built)
    out["relationship_missing"] = sorted("|".join(k) for k in want_edges if k not in have_edges)
    out["relationship_extra"] = sorted("|".join(map(str, k)) for k in have_edges if k not in want_edges)
    return out


# ---------------------------------------------------------------- command line

def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--profile", default=None, help="AWS profile (default: the environment's)")
    sub = ap.add_subparsers(dest="command", required=True)
    p = sub.add_parser("snapshot"); p.add_argument("--out", required=True, type=Path)
    p = sub.add_parser("residue"); p.add_argument("--snapshot", required=True, type=Path); p.add_argument("--out", required=True, type=Path)
    p = sub.add_parser("declare")
    for name in ("--snapshot", "--exclude", "--out"):
        p.add_argument(name, required=True, type=Path)
    p.add_argument("--name", required=True, help="version name of the baseline, for example gamma-baseline-1")
    p = sub.add_parser("reset")
    p.add_argument("--baseline", required=True, type=Path); p.add_argument("--work", required=True, type=Path)
    p.add_argument("--execute", action="store_true"); p.add_argument("--confirm", default="")
    p.add_argument("--pause-ms", type=int, default=100, help="pause between batches of 25 (stream consumers)")
    p = sub.add_parser("redrive")
    p.add_argument("--work", required=True, type=Path); p.add_argument("--execute", action="store_true")
    p.add_argument("--confirm", default=""); p.add_argument("--per-second", type=float, default=10.0)
    p = sub.add_parser("compare-graph")
    p.add_argument("--snapshot", required=True, type=Path); p.add_argument("--export", required=True, type=Path)
    p.add_argument("--out", type=Path, default=None)
    args = ap.parse_args(argv)

    word = {"reset": RESET_WORD, "redrive": REDRIVE_WORD}.get(args.command)
    if word and args.execute and args.confirm != word:
        print(f"refused: --execute needs --confirm {word}")
        return 2
    if args.command == "snapshot":
        take_snapshot(client(args.profile), args.out)
        print((args.out / "manifest.json").read_text())
        return 0
    if args.command == "residue":
        found = classify(read_folder(args.snapshot)[1])
        args.out.write_text(json.dumps(found, indent=1))
        print(f"test {len(found['test'])}, review {len(found['review'])} -> {args.out}")
        return 0
    if args.command == "declare":
        data = read_folder(args.snapshot, "snapshot")[1]
        listed = json.loads(args.exclude.read_text())
        excluded = {e["id"] for e in listed["test"]}  # only what a rule matched; move a "review" entry into "test" to leave it out
        kept = without(data, excluded)
        manifest = write_folder(args.out, kept, {"kind": "baseline", "name": args.name, "excluded_records": len(excluded)})
        print(json.dumps(manifest, indent=1))
        return 0
    if args.command == "reset":
        return reset(client(args.profile), args.baseline, args.work, args.execute, args.pause_ms / 1000.0)
    if args.command == "redrive":
        return redrive(client(args.profile), args.work, args.execute, args.per_second)
    found = compare_graph(read_folder(args.snapshot)[1], read_export(args.export, "nodes.ndjson.gz"),
                          read_export(args.export, "relationships.ndjson.gz"))
    if args.out:
        args.out.write_text(json.dumps(found, indent=1))
    print("\n".join(f"  {k}: {len(v)}" for k, v in found.items()))
    return 1 if any(found.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
