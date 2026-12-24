"""ENC-TSK-U76: tracker.set on acceptance_criteria never accepts a criterion.

Run: python3 -m pytest test_acceptance_set_cannot_accept_u76.py -q
"""

from __future__ import annotations

import json
import os
import sys
from unittest import mock

import pytest

sys.path.insert(0, os.path.dirname(__file__))
import lambda_function as tm  # noqa: E402

DONE = {"description": "first", "evidence": "proof", "evidence_acceptance": True}
OPEN = {"description": "second", "evidence": "", "evidence_acceptance": False}


def refused(sent, stored=(DONE, OPEN), error=None):
    read = mock.Mock(side_effect=error, return_value={"acceptance_criteria": [dict(c) for c in stored]})
    with mock.patch.object(tm, "_get_record_full", read):
        criteria, problem = tm._normalize_acceptance_criteria_value("task", sent)
        assert problem is None
        return tm._set_cannot_accept_refusal("enceladus", "task", "ENC-TSK-9", criteria), read


def test_an_accepted_criterion_passes_through_unchanged_beside_new_ones():
    answer, _ = refused([DONE, OPEN, "a third"])
    assert answer is None


def test_a_list_without_accepted_criteria_reads_nothing():
    answer, read = refused([OPEN])
    assert answer is None and read.call_count == 0


@pytest.mark.parametrize("sent", [
    [DONE, {**OPEN, "evidence_acceptance": True}],
    [{**DONE, "description": "reworded"}, OPEN],
    [{**DONE, "evidence": "other"}, OPEN],
    [DONE, DONE],
    json.dumps([{**OPEN, "evidence_acceptance": True}]),
])
def test_accepting_through_set_is_refused(sent):
    answer, _ = refused(sent)
    assert answer["statusCode"] == 400 and "set_acceptance_evidence" in answer["body"]


def test_a_record_that_cannot_be_read_refuses():
    answer, _ = refused([DONE], error=RuntimeError("down"))
    assert answer["statusCode"] == 503


def test_the_field_update_refuses_before_any_write():
    body = {"field": "acceptance_criteria", "value": [{**OPEN, "evidence_acceptance": True}],
            "write_source": {"provider": "u76-test", "channel": "test"}}
    ddb = mock.MagicMock()
    with mock.patch.object(tm, "_get_record_full", return_value={"acceptance_criteria": [OPEN]}), \
            mock.patch.object(tm, "_get_ddb", return_value=ddb), \
            mock.patch.object(tm, "_get_record_raw", return_value={"status": {"S": "open"}}):
        answer = tm._handle_update_field("enceladus", "task", "ENC-TSK-9", body)
    assert answer["statusCode"] == 400 and "set_acceptance_evidence" in answer["body"]
    assert not ddb.update_item.called and not ddb.transact_write_items.called
