#!/usr/bin/env python3
"""ranking_baseline: the ranking-parity runner of the v5 substrate swap (ENC-TSK-T85-0K; BRD DOC-6ABF9A811A54 V5-FR-4, decision D-A).

Read only. `take` runs `elr compact_context --mode record` over a list of anchor records on one profile and stores, per anchor, the ranked
record ids the hybrid retrieval returned, the graph algorithm the answer says it used, and the wall time. `compare` reads two such files
(Neo4j before the read switch, FalkorDB after) and reports, per anchor and in total, the overlap of the top-N lists (Jaccard), the rank
agreement on the shared ids (Spearman), and the shares the BRD names.

The comparison must run with the SAME graph signal on both engines: cypher_fallback (the signal production uses today). inproc_ppr is a
gamma experiment (ENC-TSK-S55) and must not run during it: an anchor whose answer names another algorithm than --expect-mode is recorded
as a mode mismatch, and one whose answer names NO algorithm as "algorithm unknown"; both are left out of the overlap numbers, so a
baseline taken with the wrong signal, or read with a wrong guess of the ELR shape, cannot pass for a clean one.

The shape of the ELR answer is read defensively (the first list of objects that carry record_id, the first graph_algorithm); the FIRST real
run on one anchor (--sample 1 --show-shape) prints what was found so the reading can be confirmed before the full run.

stdlib only. Usage:
  take    --profile gamma --anchors-file F | --sample N [--top-n 20] [--expect-mode cypher_fallback] --out FILE
  compare BASELINE.json CANDIDATE.json [--top-n 20]
"""
from __future__ import annotations

import argparse
import json
import math
import os
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

ELR = os.path.expanduser("~/.enceladus/elr/elr")
ELR_PROFILE = {"gamma": "v4-gamma", "prod": "prod"}  # the ELR names its environments prod and v4-gamma; "gamma" is refused ("invalid choice")


def run_elr(args: List[str], timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run([ELR] + args, capture_output=True, text=True, timeout=timeout)


def sample_ids(profile: str, n: int) -> List[str]:
    """The ids of the first closed tasks of the project, from `elr list` (read only), under the ELR's own profile name."""
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        prof = ELR_PROFILE.get(profile, profile)
        base = ["list", "--project", "enceladus", "--type", "task", "--status", "closed", "--lists-dir", d, "--profile", prof]
        run_elr(base + ["--census"])  # the ELR pages only from a census file it wrote itself
        run_elr(base + ["--page-size", str(min(max(n, 1), 200)), "--pages", "1"])
        ids: List[str] = []
        for fn in sorted(os.listdir(d)):
            if fn.endswith(".ids"):
                with open(os.path.join(d, fn)) as fh:
                    ids += [ln.strip() for ln in fh if ln.strip()]
    return ids[:n]


def find_ids(obj: Any) -> List[str]:
    """The ranked record ids in an ELR answer. The real ELR answer carries "ranking": a list of rows, the record id first
    ([["ENC-TSK-C64","task",1,...], ...]); read first (proven on the first real run, ENC-TSK-T85-0K). Otherwise the first list
    (depth first) whose items are objects carrying record_id."""
    if isinstance(obj, dict) and isinstance(obj.get("ranking"), list) and obj["ranking"] \
            and all(isinstance(r, list) and r and isinstance(r[0], str) for r in obj["ranking"]):
        return [r[0] for r in obj["ranking"]]
    if isinstance(obj, list):
        if obj and all(isinstance(x, dict) and "record_id" in x for x in obj):
            return [str(x["record_id"]) for x in obj]
        for x in obj:
            got = find_ids(x)
            if got:
                return got
    elif isinstance(obj, dict):
        for v in obj.values():
            got = find_ids(v)
            if got:
                return got
    return []


def find_key(obj: Any, key: str) -> Optional[Any]:
    if isinstance(obj, dict):
        if key in obj:
            return obj[key]
        for v in obj.values():
            got = find_key(v, key)
            if got is not None:
                return got
    elif isinstance(obj, list):
        for v in obj:
            got = find_key(v, key)
            if got is not None:
                return got
    return None


def parse_answer(text: str) -> Dict[str, Any]:
    try:
        obj = json.loads(text)
    except ValueError:
        return {"ids": [], "algorithm": None, "graph_signal": None, "parse_error": True}
    avail = find_key(obj, "signal_availability")
    graph = avail.get("graph") if isinstance(avail, dict) else None  # True/False when the answer says; None when it does not
    return {"ids": find_ids(obj), "algorithm": find_key(obj, "graph_algorithm"), "graph_signal": graph, "parse_error": False}


def take(profile: str, anchors: List[str], top_n: int, expect_mode: str, runner=run_elr, clock=time.perf_counter,
         show_shape: bool = False) -> Dict[str, Any]:
    rows: List[Dict[str, Any]] = []
    for rid in anchors:
        t0 = clock()
        try:
            cp = runner(["compact_context", "--mode", "record", "--record-id", rid, "--profile", ELR_PROFILE.get(profile, profile), "--top-n", str(top_n), "--json"])
            ok = cp.returncode == 0
            parsed = parse_answer(cp.stdout) if ok else {"ids": [], "algorithm": None, "graph_signal": None, "parse_error": False}
        except subprocess.TimeoutExpired:
            ok, parsed = False, {"ids": [], "algorithm": None, "graph_signal": None, "parse_error": False}
        row = {"anchor": rid, "ok": ok, "ids": parsed["ids"][:top_n], "algorithm": parsed["algorithm"],
               "wall_ms": round((clock() - t0) * 1000.0, 1), "parse_error": parsed["parse_error"],
               # an answer that names the WRONG algorithm, or NO algorithm (a wrong reading of the ELR shape would look the same), is out
               "mode_mismatch": bool(ok and parsed["algorithm"] != expect_mode),
               "algorithm_unknown": bool(ok and parsed["algorithm"] in (None, "")),
               # the answer says it had no graph signal (gamma today: 29 of 141 answers): reported on its own, never mixed into the overlap
               "graph_signal": parsed["graph_signal"], "no_graph_signal": bool(ok and parsed["graph_signal"] is False)}
        if show_shape and ok:
            row["shape"] = {"ids_found": len(parsed["ids"]), "algorithm_found": parsed["algorithm"]}
        rows.append(row)
    return {"profile": profile, "taken_at": int(time.time()), "top_n": top_n, "expect_mode": expect_mode, "anchors": rows,
            "summary": {"anchors": len(rows), "ok": sum(1 for r in rows if r["ok"]),
                        "mode_mismatch": sum(1 for r in rows if r["mode_mismatch"]),
                        "algorithm_unknown": sum(1 for r in rows if r["algorithm_unknown"]),
                        "no_graph_signal": sum(1 for r in rows if r["no_graph_signal"]),
                        "no_graph_signal_share": round(sum(1 for r in rows if r["no_graph_signal"]) / max(sum(1 for r in rows if r["ok"]), 1), 4),
                        "graph_signal_not_stated": sum(1 for r in rows if r["ok"] and r["graph_signal"] is None),
                        "empty": sum(1 for r in rows if r["ok"] and not r["ids"]),
                        "wall_ms": percentiles([r["wall_ms"] for r in rows if r["ok"]])}}


def percentile(values: List[float], p: float) -> Optional[float]:
    vals = sorted(values)
    return vals[max(1, math.ceil(p / 100.0 * len(vals))) - 1] if vals else None


def percentiles(values: List[float]) -> Dict[str, Optional[float]]:
    return {"p50": percentile(values, 50), "p95": percentile(values, 95), "n": len(values)}


def jaccard(a: List[str], b: List[str]) -> float:
    sa, sb = set(a), set(b)
    return 1.0 if not sa and not sb else len(sa & sb) / len(sa | sb)


def spearman(a: List[str], b: List[str]) -> Optional[float]:
    """Rank correlation over the ids both lists hold (re-ranked inside the intersection); None under 2 shared ids."""
    shared = [x for x in a if x in set(b)]
    n = len(shared)
    if n < 2:
        return None
    ra = {x: i for i, x in enumerate(shared)}
    rb = {x: i for i, x in enumerate(x for x in b if x in set(a))}
    d2 = sum((ra[x] - rb[x]) ** 2 for x in shared)
    return 1.0 - 6.0 * d2 / (n * (n * n - 1))


def compare(base: Dict[str, Any], cand: Dict[str, Any], top_n: Optional[int] = None) -> Dict[str, Any]:
    n = top_n or min(base.get("top_n", 20), cand.get("top_n", 20))
    bmap = {r["anchor"]: r for r in base["anchors"]}
    per: List[Dict[str, Any]] = []
    for r in cand["anchors"]:
        b = bmap.get(r["anchor"])
        if b is None:
            per.append({"anchor": r["anchor"], "skipped": "not in the baseline"})
            continue
        if not (b["ok"] and r["ok"]):
            per.append({"anchor": r["anchor"], "skipped": "a side failed"})
            continue
        if b.get("algorithm_unknown") or r.get("algorithm_unknown"):
            per.append({"anchor": r["anchor"], "skipped": "algorithm unknown (the answer names none: the reading of the ELR shape is not proven)"})
            continue
        if b.get("mode_mismatch") or r.get("mode_mismatch"):
            per.append({"anchor": r["anchor"], "skipped": "mode mismatch (not the same graph signal)"})
            continue
        bi, ci = b["ids"][:n], r["ids"][:n]
        per.append({"anchor": r["anchor"], "jaccard": round(jaccard(bi, ci), 4), "spearman": spearman(bi, ci),
                    "top1_same": bool(bi and ci and bi[0] == ci[0]), "both_empty": not bi and not ci})
    used = [p for p in per if "jaccard" in p]
    sp = [p["spearman"] for p in used if p["spearman"] is not None]
    return {"top_n": n, "baseline_profile": base.get("profile"), "candidate_profile": cand.get("profile"), "compared": len(used),
            "skipped": [{"anchor": p["anchor"], "why": p["skipped"]} for p in per if "skipped" in p],
            "jaccard": {"mean": round(sum(p["jaccard"] for p in used) / len(used), 4) if used else None,
                        "p05": percentile([p["jaccard"] for p in used], 5)},
            "spearman": {"mean": round(sum(sp) / len(sp), 4) if sp else None, "n": len(sp)},
            "top1_same_share": round(sum(1 for p in used if p["top1_same"]) / len(used), 4) if used else None,
            "latency_ms": {"baseline": base.get("summary", {}).get("wall_ms"), "candidate": cand.get("summary", {}).get("wall_ms")},
            "no_graph_signal_share": {"baseline": base["summary"].get("no_graph_signal_share"),
                                      "candidate": cand["summary"].get("no_graph_signal_share"),
                                      "worse_on_candidate": (cand["summary"].get("no_graph_signal_share") or 0) > (base["summary"].get("no_graph_signal_share") or 0)},
            "empty_share": {"baseline": round(base["summary"]["empty"] / max(base["summary"]["ok"], 1), 4),
                            "candidate": round(cand["summary"]["empty"] / max(cand["summary"]["ok"], 1), 4)}}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("take")
    t.add_argument("--profile", required=True, choices=["gamma", "prod"])
    t.add_argument("--anchors-file")
    t.add_argument("--sample", type=int, default=0)
    t.add_argument("--top-n", type=int, default=20)
    t.add_argument("--expect-mode", default="cypher_fallback", choices=["cypher_fallback", "inproc_ppr", "gds_pagerank"])
    t.add_argument("--show-shape", action="store_true")
    t.add_argument("--out", required=True)
    c = sub.add_parser("compare")
    c.add_argument("baseline")
    c.add_argument("candidate")
    c.add_argument("--top-n", type=int)
    a = ap.parse_args(argv)
    if a.cmd == "compare":
        print(json.dumps(compare(json.load(open(a.baseline)), json.load(open(a.candidate)), a.top_n), indent=1))
        return 0
    if a.anchors_file:
        anchors = [ln.strip() for ln in open(a.anchors_file) if ln.strip()]
    elif a.sample:
        anchors = sample_ids(a.profile, a.sample)
    else:
        print("give --anchors-file or --sample", file=sys.stderr)
        return 2
    result = take(a.profile, anchors, a.top_n, a.expect_mode, show_shape=a.show_shape)
    with open(a.out, "w") as fh:
        json.dump(result, fh, indent=1)
    print(json.dumps(result["summary"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
