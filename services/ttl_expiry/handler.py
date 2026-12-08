"""TTL expiry - revokes catalogue role grants that have passed their TTL.

With no approval gate on production grants (portal-plan.md R2), auto-expiry is a
PRIMARY control rather than a convenience. If this function stops running,
production grants accumulate silently and the only remaining control is the
monthly review. Alarm on its failure accordingly.

Triggered hourly by EventBridge. Idempotent: a grant already revoked is skipped,
and a grant that cannot be revoked stays active so the next run retries it.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any

import boto3
from boto3.dynamodb.conditions import Key

_dynamodb = boto3.resource("dynamodb")
_lambda = boto3.client("lambda")

GRANTS_TABLE = _dynamodb.Table(os.environ["GRANTS_TABLE"])
ADAPTER_FUNCTIONS: dict[str, str] = json.loads(os.environ["ADAPTER_FUNCTION_MAP"])
AUDIT_FUNCTION = os.environ["AUDIT_FUNCTION"]

BATCH_LIMIT = int(os.environ.get("TTL_BATCH_LIMIT", "100"))


def lambda_handler(event: dict, context: Any = None) -> dict:
    now = datetime.now(timezone.utc)

    due = GRANTS_TABLE.query(
        IndexName="status-expiry-index",
        KeyConditionExpression=Key("status").eq("active")
        & Key("expires_at").lt(int(now.timestamp())),
        Limit=BATCH_LIMIT,
    ).get("Items", [])

    revoked = 0
    failed = 0

    for grant in due:
        platform = str(grant["platform"])
        function_name = ADAPTER_FUNCTIONS.get(platform)

        if not function_name:
            print(
                json.dumps(
                    {"message": "no adapter configured", "platform": platform}
                )
            )
            failed += 1
            continue

        payload = {
            "operation": "revoke_role",
            "account": grant["account"],
            "target_id": grant["target_id"],
            "environment": grant["environment"],
            "catalogue_role": grant["catalogue_role"],
            # Stable key: a replayed sweep must not double-revoke.
            "idempotency_key": f"ttl-{grant['grant_id']}",
            "correlation_id": f"ttl-{grant['grant_id']}",
            "requested_by": "system:ttl-expiry",
        }

        response = _lambda.invoke(
            FunctionName=function_name,
            InvocationType="RequestResponse",
            Payload=json.dumps(payload).encode(),
        )
        result = json.loads(response["Payload"].read() or b"{}")
        outcome = result.get("outcome", "failed")

        if outcome == "success":
            GRANTS_TABLE.update_item(
                Key={"grant_id": grant["grant_id"]},
                UpdateExpression="SET #s = :revoked, revoked_at = :now",
                ExpressionAttributeNames={"#s": "status"},
                ExpressionAttributeValues={
                    ":revoked": "revoked",
                    ":now": now.isoformat(),
                },
            )
            revoked += 1
        else:
            # Left active deliberately. A grant that cannot be revoked must stay
            # visible rather than being marked done.
            failed += 1

        _lambda.invoke(
            FunctionName=AUDIT_FUNCTION,
            InvocationType="Event",
            Payload=json.dumps(
                {
                    "action": f"Expire role {grant['catalogue_role']}",
                    "account": grant["account"],
                    "target_id": grant["target_id"],
                    "environment": grant["environment"],
                    "platform": platform,
                    "before": grant["catalogue_role"],
                    "after": result.get("after", "unchanged"),
                    "outcome": outcome,
                    "requested_by": "system:ttl-expiry",
                    "correlation_id": payload["correlation_id"],
                    "request_id": grant["grant_id"],
                    "detail": "Automatic expiry at end of TTL.",
                }
            ).encode(),
        )

    print(
        json.dumps(
            {
                "message": "ttl sweep complete",
                "due": len(due),
                "revoked": revoked,
                "failed": failed,
            }
        )
    )
    return {"due": len(due), "revoked": revoked, "failed": failed}
