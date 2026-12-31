#!/usr/bin/env python3
"""Read the list of checks that cannot pass on gamma (ENC-TSK-V39-0D).

A check result is one of pass, fail, skip, expected_difference or
not_applicable. Only a failure on gamma of a listed check is relabelled; every
other result is returned as it came in.
"""
from __future__ import annotations

import json
from pathlib import Path

LIST_PATH = Path(__file__).with_name("gamma_expected_differences.json")


def load(path: Path = LIST_PATH) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def entry_for(check_id: str, listed: dict | None = None) -> dict | None:
    listed = listed or load()
    return next((item for item in listed["checks"] if item["id"] == check_id), None)


def classify(check_id: str, environment: str, status: str, listed: dict | None = None) -> str:
    if environment != "gamma" or status != "fail":
        return status
    entry = entry_for(check_id, listed)
    return entry["result"] if entry else status
