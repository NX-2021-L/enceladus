#!/usr/bin/env python3
"""Graph plane deploy helper (ENC-TSK-T84-0M, ENC-PLN-111).

Called by .github/workflows/graph-plane-deploy.yml. It holds the parts of the governed deploy that are logic, not
AWS calls, so they can be tested without a runner:

  validate   check every dispatch input before anything touches AWS
  label      require io's `cost-approved` label on a named pull request: present and not removed; prints who applied it
  sha256     print the sha256 of a file
  params     print the `--parameter-overrides` list for one stack part

Nothing here reads, prints or stores a secret. The GitHub token is read from GH_TOKEN only by `label`.
Exit 0 = ok, 1 = refused, 2 = could not run.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.request

PARTS = ("network", "image", "host", "function")
# Parts that create something billed every month and therefore need io's label.
LABELLED_PARTS = ("network", "host")

PLANE_RE = re.compile(r"^[a-z][a-z0-9-]{1,11}$")
TAG_RE = re.compile(r"^v?(6\.(0\.([3-9]|[1-9][0-9]+)|[1-9][0-9]*\.[0-9]+)|[7-9]\.[0-9]+\.[0-9]+)$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
IMAGE_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
DIGEST_RE = IMAGE_ID_RE
SOURCES = ("release", "public")
LAYER_RE = re.compile(r"^arn:aws[a-z-]*:lambda:[a-z0-9-]+:[0-9]{12}:layer:[A-Za-z0-9_-]+:[0-9]+$")
ROLE_RE = re.compile(r"^[A-Za-z0-9+=,.@_-]{1,64}$")
ASSET_RE = re.compile(r"^[A-Za-z0-9._-]+\.tar\.gz$")
RELEASE_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def die(msg: str, code: int = 1) -> None:
    print(f"graph-plane-deploy: {msg}", file=sys.stderr)
    sys.exit(code)


def stack_name(part: str, plane: str) -> str:
    return f"enceladus-graph-{part}-{plane}"


def image_key(tag: str, sha: str, asset: str) -> str:
    return f"image/falkordb-engine-{tag.lstrip('v')}-{sha[:12]}-{asset}"


def validate(a: argparse.Namespace) -> int:
    errs = []
    if a.part not in PARTS:
        errs.append(f"part must be one of {PARTS}")
    if not PLANE_RE.match(a.plane or ""):
        errs.append("plane must match ^[a-z][a-z0-9-]{1,11}$")
    if a.part in LABELLED_PARTS and not (a.cost_pr or "").isdigit():
        errs.append(f"part {a.part} creates billed resources: cost_pr (the pull request carrying io's cost-approved label) is required")
    source = a.image_source or "release"
    if a.part == "image" and source not in SOURCES:
        errs.append(f"image_source must be one of {SOURCES}")
    if a.part in ("image", "host"):
        if not TAG_RE.match(a.engine_image_tag or ""):
            errs.append("engine_image_tag must be an explicit release at or above 6.0.3 (latest and floating tags are refused)")
        # With the public source the tarball is built by this lane, so its sha256 is an output, not an input.
        if not (a.part == "image" and source == "public") and not SHA_RE.match(a.image_sha256 or ""):
            errs.append("image_sha256 must be 64 lower-case hex characters")
    if a.part == "image":
        if not ASSET_RE.match(a.asset_name or ""):
            errs.append("asset_name must be a .tar.gz file name")
        if source == "release" and not RELEASE_RE.match(a.release_tag or ""):
            errs.append("release_tag is required for part image with image_source release")
        if source == "public" and not DIGEST_RE.match(a.image_digest or ""):
            errs.append("image_digest must be sha256:<64 hex>, the pinned digest of the public engine image")
    if a.part == "host" and not IMAGE_ID_RE.match(a.expected_image_id or ""):
        errs.append("expected_image_id must be sha256:<64 hex> (docker image inspect --format {{.Id}})")
    if a.part == "function":
        if not LAYER_RE.match(a.layer_arn or ""):
            errs.append("layer_arn must be a Lambda layer version ARN")
        roles = [r.strip() for r in (a.caller_roles or "").split(",") if r.strip()]
        if not roles or len(roles) > 6:
            errs.append("caller_roles must list 1 to 6 role names")
        for r in roles:
            if not ROLE_RE.match(r):
                errs.append(f"caller role name {r!r} is not a valid role name (give names, not ARNs)")
    for e in errs:
        print(f"::error::{e}")
    return 1 if errs else 0


def _api(url: str, token: str):
    req = urllib.request.Request(
        url,
        headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"},
    )
    with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310 (fixed https host)
        return json.load(r)


def required_label(plane: str) -> str:
    """Gamma accepts cost-approved. Every other plane needs its own label, which the gamma label cannot satisfy."""
    return "cost-approved" if plane == "gamma" else "cost-approved-prod"


def label_state(events, name="cost-approved"):
    """The latest `labeled` event of the named label, or None when it is absent or was removed afterwards."""
    state = None
    for ev in events:
        if (ev.get("label") or {}).get("name") != name:
            continue
        if ev.get("event") == "labeled":
            state = ev
        elif ev.get("event") == "unlabeled":
            state = None
    return state


def label(a: argparse.Namespace) -> int:
    token = os.environ.get("GH_TOKEN", "")
    if not token:
        die("GH_TOKEN is not set", 2)
    events, page = [], 1
    while True:
        try:
            chunk = _api(f"https://api.github.com/repos/{a.repo}/issues/{a.pr}/events?per_page=100&page={page}", token)
        except urllib.error.URLError as exc:
            die(f"could not read pull request events: {exc}", 2)
        events += chunk
        if len(chunk) < 100:
            break
        page += 1
    name = required_label(a.plane)
    state = label_state(events, name)
    if state is None:
        die(f"pull request {a.pr} does not carry the {name} label required for plane {a.plane}")
    actor = state.get("actor") or {}
    # Same standard as the repository's persistent-cost guard (.github/workflows/cost-resource-guard.yml): the label is
    # present and has not been removed. The workflow records who applied it and when; it does not require a human actor,
    # because io has the lead session apply the label on his approval (ENC-TSK-T84 ledger turn 100).
    print(
        f"{name} on pull request {a.pr} (plane {a.plane}), applied by {actor.get('login')!r} ({actor.get('type')}) at {state.get('created_at')}"
    )
    return 0


def sha256(a: argparse.Namespace) -> int:
    h = hashlib.sha256()
    with open(a.file, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    print(h.hexdigest())
    return 0


def params(a: argparse.Namespace) -> int:
    out = [f"Plane={a.plane}"]
    if a.part == "host":
        out += [
            f"EngineImageTag={a.engine_image_tag}",
            f"ImageTarballKey={image_key(a.engine_image_tag, a.image_sha256, a.asset_name)}",
            f"ImageTarballSha256={a.image_sha256}",
            f"ExpectedImageId={a.expected_image_id}",
        ]
        if a.ami_id:
            out.append(f"AmiId={a.ami_id}")
        if a.alarm_topic_arn:
            out.append(f"AlarmTopicArn={a.alarm_topic_arn}")
    elif a.part == "function":
        out += [f"HostEndpoint={a.host_endpoint}", f"ClientLayerArn={a.layer_arn}"]
        for i, r in enumerate([r.strip() for r in a.caller_roles.split(",") if r.strip()], 1):
            out.append(f"CallerRoleName{i}={r}")
    for line in out:
        print(line)
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(s):
        s.add_argument("--part", default="")
        s.add_argument("--plane", default="")
        s.add_argument("--cost-pr", dest="cost_pr", default="")
        s.add_argument("--engine-image-tag", dest="engine_image_tag", default="")
        s.add_argument("--image-sha256", dest="image_sha256", default="")
        s.add_argument("--expected-image-id", dest="expected_image_id", default="")
        s.add_argument("--release-tag", dest="release_tag", default="")
        s.add_argument("--image-source", dest="image_source", default="release")
        s.add_argument("--image-digest", dest="image_digest", default="")
        s.add_argument("--asset-name", dest="asset_name", default="")
        s.add_argument("--layer-arn", dest="layer_arn", default="")
        s.add_argument("--caller-roles", dest="caller_roles", default="")
        s.add_argument("--host-endpoint", dest="host_endpoint", default="")
        s.add_argument("--ami-id", dest="ami_id", default="")
        s.add_argument("--alarm-topic-arn", dest="alarm_topic_arn", default="")

    v = sub.add_parser("validate"); common(v); v.set_defaults(fn=validate)
    pr = sub.add_parser("params"); common(pr); pr.set_defaults(fn=params)
    lb = sub.add_parser("label"); lb.add_argument("--repo", required=True); lb.add_argument("--pr", required=True); lb.add_argument("--plane", required=True); lb.set_defaults(fn=label)
    sh = sub.add_parser("sha256"); sh.add_argument("file"); sh.set_defaults(fn=sha256)
    a = p.parse_args()
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
