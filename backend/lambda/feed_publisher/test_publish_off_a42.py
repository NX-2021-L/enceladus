"""ENC-TSK-V27 (ENC-ISS-A42): with the public publish off the list files are not built or measured."""
import contextlib
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import feed_utils
import lambda_function as fp

BUILDERS = (
    "generate_mobile_feeds",
    "generate_documents_feed",
    "_generate_deploy_pending_feed",
    "generate_reference_docs_from_s3",
)


def _run(enabled, analytics=True):
    project = {"tasks": [{"task_id": "ENC-TSK-1", "status": "open", "title": "t"}], "issues": [],
               "features": [], "lessons": [], "plans": []}
    builders = {n: MagicMock() for n in BUILDERS}
    # the real tracker feed builder, so that a change it made to the records would show in the analytics input
    builders["generate_mobile_feeds"] = MagicMock(side_effect=feed_utils.generate_mobile_feeds)
    calls = {"stage": MagicMock(return_value={}), "publish": MagicMock(return_value=[]),
             "invalidate": MagicMock(return_value="inv"), "fresh": MagicMock(return_value=True),
             "sns": MagicMock(), "events": MagicMock()}
    calls["stage"].return_value = {"tasks": "s3://b/projects/sync-stage/tasks/project=p1/ingest_ts=1/"}
    entry = feed_utils.FeedProjectEntry(name="p1", prefix="P1", path=Path("."), status="active", metadata={})
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        for name, mock in builders.items():
            stack.enter_context(patch.object(fp, name, mock))
        for p in (
            patch.object(fp, "FEED_S3_PUBLISH_ENABLED", enabled),
            patch.object(fp, "FEED_ANALYTICS_SYNC_ENABLED", analytics),
            patch.object(fp, "FEED_TEMP_DIR", Path(tmp) / "out"),
            patch.object(fp, "_all_project_entries", return_value=[entry]),
            patch.object(fp, "_ddb_client", return_value=MagicMock()),
            patch.object(fp, "fetch_from_dynamodb", return_value=project),
            patch.object(fp, "fetch_documents_from_dynamodb", return_value=[]),
            patch.object(fp, "check_freshness_sla", calls["fresh"]),
            patch.object(fp, "publish_mobile_feeds_to_s3", calls["publish"]),
            patch.object(fp, "invalidate_mobile_cf", calls["invalidate"]),
            patch.object(fp, "write_analytics_sync_stage", calls["stage"]),
            patch.object(fp, "publish_sync_message", calls["sns"]),
            patch.object(fp, "publish_eventbridge_event", calls["events"]),
            patch.object(fp.boto3, "client", return_value=MagicMock()),
        ):
            stack.enter_context(p)
        fp._publish_all(set())
        built = (Path(tmp) / "out").exists()
    return builders, calls, built


def test_publish_off_builds_publishes_and_invalidates_nothing():
    builders, calls, built = _run(False)
    for mock in builders.values():
        mock.assert_not_called()
    calls["publish"].assert_not_called()
    calls["invalidate"].assert_not_called()
    calls["fresh"].assert_called_once()
    assert not built


def test_publish_off_leaves_the_analytics_input_as_it_is_with_publish_on():
    _, on, _ = _run(True)
    _, off, _ = _run(False)
    assert off["stage"].call_args.kwargs["project_data"] == on["stage"].call_args.kwargs["project_data"]


def test_publish_on_still_builds_and_publishes():
    builders, calls, _ = _run(True)
    for mock in builders.values():
        mock.assert_called_once()
    calls["publish"].assert_called_once()


def test_analytics_off_copies_and_signals_nothing():
    _, calls, _ = _run(True, analytics=False)
    for name in ("stage", "sns", "events"):
        calls[name].assert_not_called()
    calls["publish"].assert_called_once()


def test_analytics_on_copies_and_signals():
    _, calls, _ = _run(False)
    for name in ("stage", "sns", "events"):
        calls[name].assert_called_once()


def test_both_off_still_checks_freshness():
    builders, calls, _ = _run(False, analytics=False)
    for name in ("stage", "sns", "events", "publish", "invalidate"):
        calls[name].assert_not_called()
    calls["fresh"].assert_called_once()
