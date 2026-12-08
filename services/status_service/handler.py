"""Status service - read paths for the UI.

GET /requests/{id}   poll a submitted request for per-target results
GET /accounts        list accounts, grouped by person
GET /audit           the activity log, filtered

Read-only. Nothing here mutates state, which is why it holds only
dynamodb:Query and GetItem.

Authorization note: the JWT authorizer has already validated the token. This
checks the group claim again for the audit endpoint, because reading the full
audit trail is a distinct capability from acting on accounts.
"""

from __future__ import annotations

import json
import os
from typing import Any

import boto3
from boto3.dynamodb.conditions import Key

_dynamodb = boto3.resource("dynamodb")
REQUESTS_TABLE = _dynamodb.Table(os.environ["REQUESTS_TABLE"])
AUDIT_TABLE = (
    _dynamodb.Table(os.environ["AUDIT_TABLE"]) if os.environ.get("AUDIT_TABLE") else None
)

AUDIT_GROUPS = {"ENT-APP-DBPORTAL-DBA", "ENT-APP-DBPORTAL-AUD"}


def lambda_handler(event: dict, context: Any = None) -> dict:
    path = (event.get("rawPath") or "").rstrip("/")
    params = event.get("pathParameters") or {}
    query = event.get("queryStringParameters") or {}

    if "/requests/" in path and params.get("request_id"):
        return _get_request(params["request_id"])

    if path.endswith("/audit"):
        if not _groups(event) & AUDIT_GROUPS:
            return _json(403, {"error": "not permitted to read the audit trail"})
        return _get_audit(query)

    if path.endswith("/accounts"):
        return _list_accounts(query)

    return _json(404, {"error": "unknown path"})


def _get_request(request_id: str) -> dict:
    item = REQUESTS_TABLE.get_item(Key={"request_id": request_id}).get("Item")
    if not item:
        return _json(404, {"error": "unknown request"})

    results = item.get("results")
    if isinstance(results, str):
        results = json.loads(results)

    # The UI needs the per-target breakdown, not an aggregate. A request across
    # 15 targets can succeed on 14 and fail on 1, and both halves matter.
    return _json(
        200,
        {
            "request_id": item["request_id"],
            "status": item.get("status", "queued"),
            "operation": item.get("operation"),
            "account": item.get("account"),
            "requested_by": item.get("requested_by"),
            "created_at": item.get("created_at"),
            "results": results or [],
        },
    )


def _get_audit(query: dict) -> dict:
    if AUDIT_TABLE is None:
        return _json(500, {"error": "audit table not configured"})

    account = query.get("account")
    day = query.get("day")

    if account:
        response = AUDIT_TABLE.query(
            IndexName="account-index",
            KeyConditionExpression=Key("account").eq(account),
            ScanIndexForward=False,
            Limit=int(query.get("limit", "100")),
        )
    elif day:
        response = AUDIT_TABLE.query(
            KeyConditionExpression=Key("day").eq(day),
            ScanIndexForward=False,
            Limit=int(query.get("limit", "200")),
        )
    else:
        # Never scan. An unbounded audit query would be slow and expensive, and
        # the UI always has a day or an account in context.
        return _json(
            400, {"error": "specify either ?account= or ?day=YYYY-MM-DD"}
        )

    return _json(200, {"entries": response.get("Items", [])})


def _list_accounts(query: dict) -> dict:
    """Account inventory, grouped by person.

    Phase 1 reads a cached inventory table populated by a scheduled sweep of
    each target's status procedure. Querying five databases live on every page
    load would make the UI as slow as the slowest platform.
    """
    return _json(
        200,
        {
            "accounts": [],
            "note": (
                "Populated by the scheduled inventory sweep. See "
                "build-steps.md B10."
            ),
            "filters": query,
        },
    )


def _groups(event: dict) -> set[str]:
    claims = (
        event.get("requestContext", {})
        .get("authorizer", {})
        .get("jwt", {})
        .get("claims", {})
    )
    raw = claims.get("groups") or claims.get("roles") or []
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError:
            raw = [g.strip() for g in raw.split(",")]
    return {str(g) for g in raw}


def _json(status: int, body: dict) -> dict:
    return {
        "statusCode": status,
        "headers": {"content-type": "application/json", "cache-control": "no-store"},
        "body": json.dumps(body, default=str),
    }
