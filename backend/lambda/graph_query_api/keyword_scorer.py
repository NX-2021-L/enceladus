"""ENC-TSK-T83-0I: in-process Lucene-faithful BM25F keyword scorer for engines without a native
fulltext index (FalkorDB). Aura keeps ``db.index.fulltext.queryNodes``.

Specification: run report DOC-137DC2ABDA6F (ENC-TSK-T79-0D, keyword top-20 overlap 0.890 against
Aura on the 40 anchors): Lucene BM25 (k1 1.2, b 0.75), field boosts title 3 / intent 2 /
description 1, idf and average length per field over the docs that have the field, byte4-quantised
length norm, UAX29-like tokens without stopword removal, query = whitespace-split text analysed and
deduplicated, results filtered to the request project then ranked, ties by record_id.

The term index lives in function memory, built at cold start from rows the function already reads
(no new billed resource). Pure stdlib.
"""
from __future__ import annotations

import math
import re
from collections import defaultdict
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

K1 = 1.2
B = 0.75
FIELD_BOOSTS: Tuple[Tuple[str, float], ...] = (("title", 3.0), ("intent", 2.0), ("description", 1.0))
INDEXED_LABELS = ("Task", "Issue", "Feature", "Plan", "Lesson", "Document", "Recipe", "RecipeRun")
DEFAULT_LIMIT = 25

_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+(?:['.][A-Za-z0-9_]+)*")

_NUM_FREE_VALUES = 24  # 255 - longToInt4(Integer.MAX_VALUE)


def tokenize(text: Any) -> List[str]:
    if not isinstance(text, str) or not text:
        return []
    return _TOKEN_RE.findall(text.lower())


def _long_to_int4(i: int) -> int:
    if i < 16:
        return i
    num_bits = i.bit_length()
    shift = num_bits - 4
    encoded = (i >> shift) & 0x07
    encoded |= (shift + 1) << 3
    return encoded


def int_to_byte4(i: int) -> int:
    """Lucene SmallFloat.intToByte4."""
    if i < _NUM_FREE_VALUES:
        return i
    return _NUM_FREE_VALUES + _long_to_int4(i - _NUM_FREE_VALUES)


def byte4_to_int(b: int) -> int:
    """Lucene SmallFloat.byte4ToInt (exact below 24)."""
    b &= 0xFF
    if b < _NUM_FREE_VALUES:
        return b
    bits = b - _NUM_FREE_VALUES
    if bits < 16:
        return _NUM_FREE_VALUES + bits
    shift = (bits >> 3) - 1
    decoded = ((bits & 7) | 8) << shift
    return _NUM_FREE_VALUES + decoded


def quantised_length(n: int) -> int:
    return byte4_to_int(int_to_byte4(n))


class KeywordIndex:
    """Immutable term index over {record_id: row}. Rows: record_id, project_id, labels (list),
    title, intent, description, updated_at."""

    def __init__(self, rows: Mapping[str, Mapping[str, Any]]):
        self.rows: Dict[str, Mapping[str, Any]] = dict(rows)
        self.doc_ids: List[str] = sorted(self.rows)
        self._meta: List[Tuple[str, str, Tuple[str, ...]]] = []
        self._tokens: Dict[str, List[Optional[List[str]]]] = {f: [] for f, _ in FIELD_BOOSTS}
        self._post: Dict[str, Dict[str, Dict[int, int]]] = {f: defaultdict(dict) for f, _ in FIELD_BOOSTS}
        self._qlen: Dict[str, List[int]] = {f: [] for f, _ in FIELD_BOOSTS}
        self._doc_count: Dict[str, int] = {f: 0 for f, _ in FIELD_BOOSTS}
        self._avgdl: Dict[str, float] = {}
        self.max_updated_at = ""
        totals = {f: 0 for f, _ in FIELD_BOOSTS}
        for idx, rid in enumerate(self.doc_ids):
            row = self.rows[rid]
            labels = tuple(row.get("labels") or ())
            self._meta.append((rid, str(row.get("project_id") or ""), labels))
            ua = str(row.get("updated_at") or "")
            if ua > self.max_updated_at:
                self.max_updated_at = ua
            for field, _boost in FIELD_BOOSTS:
                toks = tokenize(row.get(field))
                if not toks:
                    self._tokens[field].append(None)
                    self._qlen[field].append(0)
                    continue
                self._tokens[field].append(toks)
                self._qlen[field].append(quantised_length(len(toks)))
                self._doc_count[field] += 1
                totals[field] += len(toks)
                tf: Dict[str, int] = defaultdict(int)
                for t in toks:
                    tf[t] += 1
                post = self._post[field]
                for t, n in tf.items():
                    post[t][idx] = n
        for field, _boost in FIELD_BOOSTS:
            n = self._doc_count[field]
            self._avgdl[field] = (totals[field] / n) if n else 1.0

    def __len__(self) -> int:
        return len(self.doc_ids)

    # ---- scoring ---------------------------------------------------------------------
    def _idf(self, field: str, df: int) -> float:
        n = self._doc_count[field]
        return math.log(1.0 + (n - df + 0.5) / (df + 0.5))

    def _norm(self, field: str, doc: int) -> float:
        return K1 * (1.0 - B + B * self._qlen[field][doc] / self._avgdl[field])

    @staticmethod
    def analyse_query(query_text: str) -> List[Tuple[str, ...]]:
        """Whitespace-split, analysed, deduplicated. A piece that analyses to several terms
        (shadcn/ui) is a phrase: Aura passes it as an escaped phrase query."""
        out: List[Tuple[str, ...]] = []
        seen = set()
        for piece in (query_text or "").split():
            terms = tuple(tokenize(piece))
            if not terms or terms in seen:
                continue
            seen.add(terms)
            out.append(terms)
        return out

    def search(self, query_text: str, project_id: str, *, label: Optional[str] = None,
               limit: int = DEFAULT_LIMIT) -> List[Tuple[str, float]]:
        items = self.analyse_query(query_text)
        if not items:
            return []
        scores: Dict[int, float] = defaultdict(float)
        for terms in items:
            for field, boost in FIELD_BOOSTS:
                post = self._post[field]
                if len(terms) == 1:
                    plist = post.get(terms[0])
                    if not plist:
                        continue
                    idf = self._idf(field, len(plist))
                    for doc, tf in plist.items():
                        scores[doc] += boost * idf * tf / (tf + self._norm(field, doc))
                else:
                    lists = [post.get(t) for t in terms]
                    if any(not p for p in lists):
                        continue
                    idf = sum(self._idf(field, len(p)) for p in lists)
                    cand = set(lists[0])
                    for p in lists[1:]:
                        cand &= set(p)
                    for doc in cand:
                        tf = self._phrase_count(field, doc, terms)
                        if tf:
                            scores[doc] += boost * idf * tf / (tf + self._norm(field, doc))
        ranked: List[Tuple[str, float]] = []
        for doc, sc in scores.items():
            rid, pid, labels = self._meta[doc]
            if pid != project_id:
                continue
            if label and label not in labels:
                continue
            ranked.append((rid, sc))
        ranked.sort(key=lambda p: (-p[1], p[0]))
        return ranked[:limit]

    def _phrase_count(self, field: str, doc: int, terms: Sequence[str]) -> int:
        toks = self._tokens[field][doc] or []
        n, count = len(terms), 0
        for i in range(len(toks) - n + 1):
            if toks[i:i + n] == list(terms):
                count += 1
        return count
