#!/usr/bin/env python3
"""Resolve the SNS topic ARN the monitoring stack passes as SnsTopicArn (ENC-TSK-T75-0P).

The topic is a reviewed value of the plane, not a click in GitHub: envs/<plane>.yaml carries
monitoring_alarm_topic as a topic NAME ("" = no notification). The monitoring workflow calls this tool with
the run's region and account and passes the printed ARN (or an empty line) as SnsTopicArn.

Fails (exit 1) when the key is missing or the value is not a plain SNS topic name. The name is validated
strictly (letters, digits, hyphen, underscore, 1 to 256 characters): no ARN, colon, slash, space or quote.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

KEY = "monitoring_alarm_topic"
_LINE = re.compile(r'^' + KEY + r'\s*:\s*(?:"([^"\n]*)"|\'([^\'\n]*)\'|([^\s#"\']*))\s*(?:#.*)?$', re.MULTILINE)
_NAME = re.compile(r"^[A-Za-z0-9_-]{1,256}$")
_REGION = re.compile(r"^[a-z]{2}(-[a-z]+)+-[0-9]$")
_ACCOUNT = re.compile(r"^[0-9]{12}$")


class TopicError(ValueError):
    pass


def read_name(env_text: str) -> str:
    found = _LINE.findall(env_text)
    if not found:
        raise TopicError(f"{KEY} is missing from the environment file")
    if len(found) > 1:
        raise TopicError(f"{KEY} appears {len(found)} times in the environment file")
    a, b, c = found[0]
    return a or b or c


def resolve_arn(env_text: str, region: str, account: str) -> str:
    name = read_name(env_text)
    if name == "":
        return ""
    if not _NAME.match(name):
        raise TopicError(f"{KEY} is {name!r}: it must be a plain SNS topic name (letters, digits, - and _ only), not an ARN")
    if not _REGION.match(region or ""):
        raise TopicError(f"region {region!r} is not a region name")
    if not _ACCOUNT.match(account or ""):
        raise TopicError("account is not a 12-digit account id")
    return f"arn:aws:sns:{region}:{account}:{name}"


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--env-file", required=True)
    p.add_argument("--region", required=True)
    p.add_argument("--account", required=True)
    a = p.parse_args(argv)
    try:
        arn = resolve_arn(Path(a.env_file).read_text(), a.region, a.account)
    except (TopicError, OSError) as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1
    print(arn)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
