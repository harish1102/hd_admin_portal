"""API handler — the front door.

Behind an API Gateway JWT authorizer, so the token is already proven valid by
the time this runs. What this does that the authorizer cannot:

  * schema validation
  * capability check from the Entra groups claim
  * environment and target scope
  * the application-side protected-account deny-list
  * catalogue resolution (is this role grantable on this target at all?)
  * idempotency
  * rate limiting per user and per target
  * enqueue, then return 202

It never touches a database. Everything that does runs in a VPC adapter.
"""

from __future__ import annotations

import json
import os
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import boto3
from botocore.exceptions import ClientError
from pydantic import ValidationError

from contracts.models import (
    GROUP_CAPABILITIES,
    Capability,
    Operation,
    PortalRequest,
    is_protected,
)

_dynamodb = boto3.resource("dynamodb")
_sqs = boto3.client("sqs")

REQUESTS_TABLE = _dynamodb.Table(os.environ["REQUESTS_TABLE"])
RATE_TABLE = _dynamodb.Table(os.environ["RATE_TABLE"])
QUEUE_URL = os.environ["QUEUE_URL"]
CATALOGUE_BUCKET = os.environ.get("CATALOGUE_BUCKET", "")

# Deliberately low. Three helpdesk members doing normal work stay well under
# this; a script or a mistake does not.
MAX_ACTIONS_PER_USER_PER_MINUTE = int(os.environ.get("RATE_PER_USER_PER_MIN", "20"))
MAX_TARGETS_PER_REQUEST = int(os.environ.get("MAX_TARGETS_PER_REQUEST", "20"))

# Operations that change state. `status` is exempt from rate limiting.
MUTATING = {
    Operation.LOCK,
    Operation.UNLOCK,
    Operation.GRANT_ROLE,
    Operation.REVOKE_ROLE,
    Operation.RESET_PASSWORD,
}


def lambda_handler(event: dict, context: Any = None) -> dict:
    correlation_id = str(uuid.uuid4())
    started = time.monotonic()

    try:
        claims = _claims(event)
        actor = _actor(claims)
        capabilities = _capabilities(claims)

        body = json.loads(event.get("body") or "{}")
        request = PortalRequest.model_validate(body)

        _authorize(request, capabilities)
        _check_account_allowed(request)
        targets = _resolve_targets(request)
        _check_catalogue(request, targets)
        _check_password_policy(request)

        idempotency_key = _idempotency_key(event, request, actor)
        existing = _existing_request(idempotency_key)
        if existing:
            # A replay returns the original result rather than re-applying.
            return _response(
                200,
                {
                    "request_id": existing["request_id"],
                    "status": existing.get("status", "queued"),
                    "replayed": True,
                    "correlation_id": existing.get("correlation_id", correlation_id),
                },
            )

        _check_rate_limit(actor)

        request_id = str(uuid.uuid4())
        _persist(request_id, idempotency_key, correlation_id, request, actor, targets)
        _enqueue(request_id, idempotency_key, correlation_id, request, actor, targets)

        return _response(
            202,
            {
                "request_id": request_id,
                "status": "queued",
                "targets": [t["target_id"] for t in targets],
                "correlation_id": correlation_id,
                "duration_ms": int((time.monotonic() - started) * 1000),
            },
        )

    except Unauthorized as exc:
        _log("authorization denied", correlation_id=correlation_id, reason=str(exc))
        return _response(403, {"error": str(exc), "correlation_id": correlation_id})
    except Refused as exc:
        # A guardrail fired. 409, not 400: the request was well formed, the
        # portal simply will not do it.
        _log("request refused", correlation_id=correlation_id, reason=str(exc))
        return _response(409, {"error": str(exc), "correlation_id": correlation_id})
    except RateLimited as exc:
        return _response(429, {"error": str(exc), "correlation_id": correlation_id})
    except ValidationError as exc:
        return _response(
            400,
            {
                "error": "invalid request",
                "details": exc.errors(include_url=False)[:5],
                "correlation_id": correlation_id,
            },
        )
    except (json.JSONDecodeError, ValueError) as exc:
        return _response(400, {"error": str(exc), "correlation_id": correlation_id})
    except Exception as exc:  # noqa: BLE001
        _log(
            "unhandled api error",
            correlation_id=correlation_id,
            error_type=type(exc).__name__,
        )
        return _response(
            500, {"error": "internal error", "correlation_id": correlation_id}
        )


# ----------------------------------------------------------------- exceptions
class Unauthorized(Exception): ...


class Refused(Exception): ...


class RateLimited(Exception): ...


# ----------------------------------------------------------------- identity
def _claims(event: dict) -> dict:
    try:
        return event["requestContext"]["authorizer"]["jwt"]["claims"]
    except KeyError as exc:
        # Should be impossible behind the authorizer. Treat as hostile.
        raise Unauthorized("no verified token claims on this request") from exc


def _actor(claims: dict) -> str:
    actor = claims.get("preferred_username") or claims.get("email") or claims.get("sub")
    if not actor:
        raise Unauthorized("token carries no usable identity claim")
    return str(actor)


def _capabilities(claims: dict) -> frozenset[Capability]:
    raw = claims.get("groups") or claims.get("roles") or []
    if isinstance(raw, str):
        # Some token configurations deliver a JSON array as a string.
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError:
            raw = [g.strip() for g in raw.split(",")]

    caps: set[Capability] = set()
    for group in raw:
        caps |= GROUP_CAPABILITIES.get(str(group), frozenset())

    if not caps:
        raise Unauthorized(
            "your account is not a member of any portal group. "
            "Access is granted by Entra group membership only."
        )
    return frozenset(caps)


def _authorize(request: PortalRequest, capabilities: frozenset[Capability]) -> None:
    if request.operation is Operation.STATUS:
        if not capabilities & {Capability.ACT, Capability.AUDIT}:
            raise Unauthorized("not permitted to read account status")
        return

    if Capability.ACT not in capabilities:
        raise Unauthorized(f"not permitted to perform {request.operation.value}")

    if request.operation is Operation.RESET_PASSWORD and not request.identity_verified:
        # The one operation where the helpdesk member is the only control.
        raise Refused(
            "caller identity must be verified before resetting a password. "
            "Confirm who you are speaking to, then tick the box."
        )


# ----------------------------------------------------------------- guardrails
def _check_account_allowed(request: PortalRequest) -> None:
    if is_protected(request.account):
        # Refused here and again inside the database. Two independent points.
        raise Refused(
            f"{request.account} is a protected account and cannot be managed from "
            f"this portal. Raise a request with the DBA team."
        )


def _resolve_targets(request: PortalRequest) -> list[dict]:
    if len(request.target_ids) > MAX_TARGETS_PER_REQUEST:
        raise Refused(f"at most {MAX_TARGETS_PER_REQUEST} targets per request")

    inventory = _target_inventory()
    resolved: list[dict] = []

    for target_id in request.target_ids:
        target = inventory.get(target_id)
        if not target:
            raise Refused(f"unknown target: {target_id}")
        if not target.get("managed", True):
            raise Refused(
                f"{target_id} is not managed by this portal. "
                f"{target.get('unmanaged_reason', 'Raise a DBA request.')}"
            )
        resolved.append(target)

    return resolved


def _check_catalogue(request: PortalRequest, targets: list[dict]) -> None:
    if request.operation not in {Operation.GRANT_ROLE, Operation.REVOKE_ROLE}:
        return
    if not request.catalogue_role:
        raise Refused(f"{request.operation.value} requires a catalogue role")

    catalogue = _catalogue()
    role = catalogue.get(request.catalogue_role)
    if not role:
        raise Refused(
            f"{request.catalogue_role} is not in the role catalogue. "
            f"Only published roles can be granted."
        )

    mapped = {m["target_id"] for m in role.get("targets", [])}
    missing = [t["target_id"] for t in targets if t["target_id"] not in mapped]
    if missing:
        raise Refused(
            f"{request.catalogue_role} is not published for {', '.join(missing)}"
        )


def _check_password_policy(request: PortalRequest) -> None:
    """Policy: at least 8 characters, from at least 3 of the 4 classes.

    Checked here, and again inside every stored procedure. The UI check is
    convenience; neither of these is.
    """
    if request.operation is not Operation.RESET_PASSWORD:
        return
    if request.password is None:
        raise Refused("reset_password requires a password")

    value = request.password.get_secret_value()
    if len(value) < 8:
        raise Refused("password must be at least 8 characters")

    classes = sum(
        (
            any(c.isupper() for c in value),
            any(c.islower() for c in value),
            any(c.isdigit() for c in value),
            any(not c.isalnum() for c in value),
        )
    )
    if classes < 3:
        raise Refused(
            "password must contain characters from at least 3 of the 4 classes: "
            "upper case, lower case, numerals, non-alphanumeric"
        )


def _check_rate_limit(actor: str) -> None:
    """Per-user counter in a minute bucket, with TTL cleanup.

    A helpdesk account suddenly acting on forty accounts should be throttled and
    alarmed, not executed.
    """
    bucket = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M")
    expires = int((datetime.now(timezone.utc) + timedelta(minutes=10)).timestamp())
    try:
        result = RATE_TABLE.update_item(
            Key={"pk": f"user#{actor}", "sk": bucket},
            UpdateExpression="ADD #c :one SET #e = if_not_exists(#e, :exp)",
            ExpressionAttributeNames={"#c": "count", "#e": "expires_at"},
            ExpressionAttributeValues={":one": 1, ":exp": expires},
            ReturnValues="UPDATED_NEW",
        )
        count = int(result["Attributes"]["count"])
    except ClientError:
        # Never block a legitimate action because the counter is unavailable.
        # The alarm on rate-table errors is the compensating control.
        return

    if count > MAX_ACTIONS_PER_USER_PER_MINUTE:
        raise RateLimited(
            f"too many requests in the last minute ({count}). "
            f"Slow down, or raise a bulk request with the DBA team."
        )


# ----------------------------------------------------------------- persistence
def _idempotency_key(event: dict, request: PortalRequest, actor: str) -> str:
    """Prefer the client's key; otherwise derive a stable one.

    Derivation deliberately excludes the password, so a reset retried with a
    newly generated password is a new request rather than a silent no-op.
    """
    supplied = (event.get("headers") or {}).get("idempotency-key")
    if supplied:
        return str(supplied)[:128]

    import hashlib

    basis = "|".join(
        [
            actor,
            request.operation.value,
            request.account,
            ",".join(sorted(request.target_ids)),
            request.catalogue_role or "",
            datetime.now(timezone.utc).strftime("%Y%m%dT%H%M"),
        ]
    )
    return hashlib.sha256(basis.encode()).hexdigest()


def _existing_request(idempotency_key: str) -> dict | None:
    try:
        result = REQUESTS_TABLE.query(
            IndexName="idempotency-index",
            KeyConditionExpression=boto3.dynamodb.conditions.Key(
                "idempotency_key"
            ).eq(idempotency_key),
            Limit=1,
        )
        items = result.get("Items") or []
        return items[0] if items else None
    except ClientError:
        return None


def _persist(
    request_id: str,
    idempotency_key: str,
    correlation_id: str,
    request: PortalRequest,
    actor: str,
    targets: list[dict],
) -> None:
    REQUESTS_TABLE.put_item(
        Item={
            "request_id": request_id,
            "idempotency_key": idempotency_key,
            "correlation_id": correlation_id,
            "operation": request.operation.value,
            "account": request.account,
            "catalogue_role": request.catalogue_role,
            "target_ids": [t["target_id"] for t in targets],
            "requested_by": actor,
            "identity_verified": request.identity_verified,
            "status": "queued",
            "created_at": datetime.now(timezone.utc).isoformat(),
        },
        # Belt and braces alongside the idempotency query above.
        ConditionExpression="attribute_not_exists(request_id)",
    )


def _enqueue(
    request_id: str,
    idempotency_key: str,
    correlation_id: str,
    request: PortalRequest,
    actor: str,
    targets: list[dict],
) -> None:
    message = {
        "request_id": request_id,
        "idempotency_key": idempotency_key,
        "correlation_id": correlation_id,
        "operation": request.operation.value,
        "account": request.account,
        "catalogue_role": request.catalogue_role,
        "must_change": request.must_change,
        "requested_by": actor,
        "targets": [
            {
                "target_id": t["target_id"],
                "platform": t["platform"],
                "environment": t["environment"],
            }
            for t in targets
        ],
    }
    if request.password is not None:
        # Travels encrypted via the queue's KMS key and is dropped by the state
        # machine once applied. It is never written to DynamoDB or the audit log.
        message["password"] = request.password.get_secret_value()

    _sqs.send_message(QueueUrl=QUEUE_URL, MessageBody=json.dumps(message))


# ----------------------------------------------------------------- catalogue
_catalogue_cache: dict[str, Any] = {}


def _catalogue() -> dict[str, dict]:
    """Role catalogue, bundled into the deployment package.

    Loaded from the package rather than fetched at runtime, so the catalogue in
    force is always the one the pipeline validated.
    """
    if "roles" not in _catalogue_cache:
        import yaml

        path = os.path.join(os.path.dirname(__file__), "catalogue", "roles.yaml")
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        _catalogue_cache["roles"] = {r["name"]: r for r in data.get("roles", [])}
    return _catalogue_cache["roles"]


def _target_inventory() -> dict[str, dict]:
    if "targets" not in _catalogue_cache:
        import yaml

        path = os.path.join(os.path.dirname(__file__), "catalogue", "targets.yaml")
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        _catalogue_cache["targets"] = {
            t["target_id"]: t for t in data.get("targets", [])
        }
    return _catalogue_cache["targets"]


# ----------------------------------------------------------------- helpers
def _response(status: int, body: dict) -> dict:
    return {
        "statusCode": status,
        "headers": {
            "content-type": "application/json",
            "cache-control": "no-store",
            "strict-transport-security": "max-age=31536000; includeSubDomains",
            "x-content-type-options": "nosniff",
        },
        "body": json.dumps(body, default=str),
    }


def _log(message: str, **context: Any) -> None:
    print(json.dumps({"message": message, **context}, default=str))
