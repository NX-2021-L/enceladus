"""ENC-TSK-T75-0G: the four alarms that had no action get one, and exist only on production."""
import os
import re

import pytest

TEMPLATE = os.path.join(os.path.dirname(__file__), "..", "infrastructure", "cloudformation", "02-compute.yaml")
ALARMS = [
    "GraphConnectivityAlarm",
    "GovernanceVersionDriftAlarm",
    "RecomputeGovernanceErrorsAlarm",
    "GovernanceDriftCheckErrorsAlarm",
]


def _resource(name: str) -> str:
    with open(TEMPLATE, encoding="utf-8") as fh:
        match = re.search(rf"^  {name}:\n(?:    .*\n|\s*\n)+", fh.read(), re.M)
    assert match, name
    return match.group(0)


@pytest.mark.parametrize("name", ALARMS)
def test_alarm_is_production_only_and_notifies(name):
    block = _resource(name)
    assert re.search(r"^    Condition: IsProduction\b", block, re.M)
    assert re.search(r"^      AlarmActions:\n        - Fn::ImportValue:\n            Fn::Sub: \$\{DataStackName\}-DeadLetterTopicArn$", block, re.M)
