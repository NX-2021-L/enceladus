"""ENC-TSK-V41-0G: the replay queue for writes the second engine did not take.

A message holds the source item's table and keys and the order of the delivery that failed, never the item itself. The drain re-reads
the current item, so a replay can only write what the source holds now, and hands it to a writer that touches the second engine only,
under that engine's own version guard. A message leaves the queue only after its write succeeded; SQS moves one that keeps failing to
the dead-letter queue.
"""
from __future__ import annotations

import json
import logging
import os
from typing import Any, Callable, Dict, Optional

logger = logging.getLogger(__name__)

# a message is hidden this long once received: longer than the function's timeout, so one drain never sees it twice
VISIBILITY_S = 120
# stop taking messages when less than this is left of the invocation
TIME_FLOOR_MS = 20000.0
_clients: Dict[str, Any] = {}


def _client(name: str) -> Any:
    if name not in _clients:
        import boto3  # lazy: nothing here runs without a queue

        _clients[name] = boto3.client(name, region_name=os.environ.get("AWS_REGION", "us-west-2"))
    return _clients[name]


def queue_url_from_env() -> str:
    return (os.environ.get("GRAPH_REPLAY_QUEUE_URL") or "").strip()


def _table_of(stream_arn: str) -> str:
    return stream_arn.split(":table/", 1)[1].split("/", 1)[0] if ":table/" in stream_arn else ""


def enqueue(stream_record: Dict[str, Any], reason: str, *, sqs: Any = None, queue_url: Optional[str] = None) -> None:
    """Queue one failed second-engine write. Never raises: the primary's outcome is not the replay's to change."""
    url = queue_url_from_env() if queue_url is None else queue_url
    if not url:
        return
    try:
        ddb = stream_record.get("dynamodb") or {}
        table, keys = _table_of(str(stream_record.get("eventSourceARN") or "")), ddb.get("Keys")
        if not table or not keys:
            logger.error("[ERROR] secondary replay: this write has no source table or keys, so it cannot be queued: %s", reason)
            return
        (sqs or _client("sqs")).send_message(QueueUrl=url, MessageBody=json.dumps(
            {"table": table, "keys": keys, "at": ddb.get("ApproximateCreationDateTime"), "seq": ddb.get("SequenceNumber"),
             "reason": str(reason)[:300]}))
    except Exception:  # noqa: BLE001
        logger.exception("[ERROR] secondary replay: the failed write could not be queued; the engines diverge for it")


def _as_stream_record(message: Dict[str, Any], ddb: Any) -> Dict[str, Any]:
    item = ddb.get_item(TableName=message["table"], Key=message["keys"], ConsistentRead=True).get("Item")
    change: Dict[str, Any] = {"Keys": message["keys"], "ApproximateCreationDateTime": message.get("at"), "SequenceNumber": message.get("seq")}
    if item:
        change["NewImage"] = item
    return {"eventName": "MODIFY" if item else "REMOVE", "dynamodb": change}


def drain(write: Callable[[Dict[str, Any]], None], *, sqs: Any = None, ddb: Any = None, queue_url: Optional[str] = None,
          time_left_ms: Optional[Callable[[], float]] = None) -> Dict[str, int]:
    """Replay what is queued, until the queue is empty or the invocation is running out of time."""
    out = {"replayed": 0, "failed": 0}
    url = queue_url_from_env() if queue_url is None else queue_url
    if not url:
        return out
    sqs, ddb = sqs or _client("sqs"), ddb or _client("dynamodb")
    while time_left_ms is None or time_left_ms() > TIME_FLOOR_MS:
        messages = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, VisibilityTimeout=VISIBILITY_S).get("Messages") or []
        if not messages:
            break
        for message in messages:
            if time_left_ms is not None and time_left_ms() <= TIME_FLOOR_MS:
                return out
            try:
                write(_as_stream_record(json.loads(message["Body"]), ddb))
                sqs.delete_message(QueueUrl=url, ReceiptHandle=message["ReceiptHandle"])
                out["replayed"] += 1
            except Exception:  # noqa: BLE001
                out["failed"] += 1
                logger.exception("[ERROR] secondary replay of one queued write failed; it stays queued")
    return out
