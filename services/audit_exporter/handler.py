"""Audit exporter - DynamoDB stream to S3 Object Lock.

The DynamoDB copy is a 90-day query window. This is the permanent record.

Writes with PutObject only. The role has no DeleteObject and no
PutObjectRetention, and the bucket is in Object Lock compliance mode, so an
object cannot be removed or its retention shortened by anyone - including an
account administrator - until the retention period expires.

A failed export must raise. Returning success on a failed batch would lose audit
rows silently, which is the one failure mode this whole design exists to avoid.
"""

from __future__ import annotations

import gzip
import json
import os
from datetime import datetime, timezone
from typing import Any

import boto3

_s3 = boto3.client("s3")
AUDIT_BUCKET = os.environ["AUDIT_BUCKET"]


def lambda_handler(event: dict, context: Any = None) -> dict:
    rows: list[dict] = []

    for record in event.get("Records", []):
        # Only new rows. Audit entries are never updated, so an UPDATE or
        # REMOVE event means something has gone wrong upstream.
        if record.get("eventName") != "INSERT":
            print(
                json.dumps(
                    {
                        "message": "unexpected stream event on audit table",
                        "event_name": record.get("eventName"),
                    }
                )
            )
            continue
        image = record["dynamodb"].get("NewImage", {})
        rows.append({key: _plain(value) for key, value in image.items()})

    if not rows:
        return {"exported": 0}

    now = datetime.now(timezone.utc)
    # Hive-style partitioning so Athena can query the archive without scanning
    # the whole bucket.
    key = (
        f"audit/year={now:%Y}/month={now:%m}/day={now:%d}/"
        f"{now:%Y%m%dT%H%M%S}-{context.aws_request_id if context else 'local'}.json.gz"
    )

    body = gzip.compress(
        "\n".join(json.dumps(row, default=str) for row in rows).encode()
    )

    _s3.put_object(
        Bucket=AUDIT_BUCKET,
        Key=key,
        Body=body,
        ContentType="application/json",
        ContentEncoding="gzip",
        ServerSideEncryption="AES256",
    )

    print(json.dumps({"message": "audit exported", "rows": len(rows), "key": key}))
    return {"exported": len(rows), "key": key}


def _plain(value: dict) -> Any:
    """Flatten a DynamoDB attribute value."""
    if "S" in value:
        return value["S"]
    if "N" in value:
        number = value["N"]
        return int(number) if "." not in number else float(number)
    if "BOOL" in value:
        return value["BOOL"]
    if "NULL" in value:
        return None
    if "L" in value:
        return [_plain(item) for item in value["L"]]
    if "M" in value:
        return {k: _plain(v) for k, v in value["M"].items()}
    return str(value)
