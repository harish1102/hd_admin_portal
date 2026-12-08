"""Audit writer - the single writer to the audit store.

One Lambda, one writer, so the schema cannot drift and nothing else can inject
rows. Invoked by the state machine after every target operation.

Two rules this enforces:

  1. The password is never recorded. If it were here, every auditor would
     effectively hold user credentials.
  2. Rows are written once and never updated. A DynamoDB stream exports them to
     S3 with Object Lock, where not even this function can delete them.
"""

from __future__ import annotations

import json
import os
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import boto3

_dynamodb = boto3.resource("dynamodb")
AUDIT_TABLE = _dynamodb.Table(os.environ["AUDIT_TABLE"])

# Queryable window in DynamoDB. The permanent record lives in S3.
RETENTION_DAYS = int(os.environ.get("AUDIT_QUERY_RETENTION_DAYS", "90"))

_FORBIDDEN_KEYS = {"password", "passwd", "pwd", "secret", "token", "credential"}


def lambda_handler(event: dict, context: Any = None) -> dict:
    now = datetime.now(timezone.utc)
    audit_id = str(uuid.uuid4())

    detail = event.get("detail")
    if isinstance(detail, dict):
        # Defensive: a caller should never send a credential here, but if a
        # future change does, it stops at this boundary.
        detail = {k: v for k, v in detail.items() if k.lower() not in _FORBIDDEN_KEYS}
        detail = json.dumps(detail, default=str)[:2000]
    elif detail is not None:
        detail = str(detail)[:2000]

    item = {
        "audit_id": audit_id,
        "at": now.isoformat(),
        # Partition by day so the common query - "what happened recently" -
        # does not scan the table.
        "day": now.strftime("%Y-%m-%d"),
        "actor": str(event.get("requested_by", "unknown")),
        "action": str(event.get("action", "unknown")),
        "account": str(event.get("account", "unknown")),
        "target_id": str(event.get("target_id", "unknown")),
        "environment": str(event.get("environment", "unknown")),
        "platform": str(event.get("platform", "unknown")),
        "before": _nullable(event.get("before")),
        "after": _nullable(event.get("after")),
        "outcome": str(event.get("outcome", "failed")),
        "detail": detail,
        "correlation_id": str(event.get("correlation_id", "unknown")),
        "request_id": str(event.get("request_id", "unknown")),
        "expires_at": int((now + timedelta(days=RETENTION_DAYS)).timestamp()),
    }

    AUDIT_TABLE.put_item(Item=item)

    print(
        json.dumps(
            {
                "message": "audit written",
                "audit_id": audit_id,
                "outcome": item["outcome"],
                "account": item["account"],
                "target_id": item["target_id"],
                "correlation_id": item["correlation_id"],
            }
        )
    )
    return {"audit_id": audit_id, "at": item["at"]}


def _nullable(value: Any) -> str | None:
    return None if value is None else str(value)[:256]
