"""Credential acquisition.

Order of preference, and the reasoning:

1. IAM database authentication (Aurora PostgreSQL, Aurora MySQL) or
   GetCredentials (Redshift). A short-lived token, nothing stored, nothing to
   rotate, and the DB session ties back to a named IAM principal in CloudTrail.
2. Secrets Manager. Needed for Oracle and SQL Server, which have no IAM auth.
   Rotation enabled, and the secret's resource policy must exclude developers.

Secrets are cached for the life of the execution environment because a warm
Lambda would otherwise call Secrets Manager on every single invocation, which
costs money and adds latency for no benefit.
"""

from __future__ import annotations

import json
import os
import time
from typing import Any

import boto3
from botocore.config import Config

from .errors import PortalFailure

_BOTO_CONFIG = Config(
    connect_timeout=3,
    read_timeout=5,
    retries={"max_attempts": 3, "mode": "standard"},
)

# token/secret cache: key -> (value, expires_at_epoch)
_cache: dict[str, tuple[Any, float]] = {}

_SECRET_TTL = 300.0  # 5 minutes
_IAM_TOKEN_TTL = 600.0  # tokens last 15 minutes; refresh well before


def _cached(key: str) -> Any | None:
    entry = _cache.get(key)
    if entry and entry[1] > time.time():
        return entry[0]
    return None


def _store(key: str, value: Any, ttl: float) -> Any:
    _cache[key] = (value, time.time() + ttl)
    return value


def get_secret(secret_id: str) -> dict:
    """Fetch and parse a Secrets Manager JSON secret."""
    cached = _cached(f"secret:{secret_id}")
    if cached is not None:
        return cached

    try:
        client = boto3.client("secretsmanager", config=_BOTO_CONFIG)
        raw = client.get_secret_value(SecretId=secret_id)["SecretString"]
        parsed = json.loads(raw)
    except Exception as exc:  # noqa: BLE001 - surfaced as a failure, not a refusal
        # Deliberately does not include the secret id's contents or any value.
        raise PortalFailure(
            f"could not retrieve credentials for this target: {type(exc).__name__}"
        ) from exc

    return _store(f"secret:{secret_id}", parsed, _SECRET_TTL)


def get_rds_iam_token(host: str, port: int, user: str, region: str) -> str:
    """Short-lived auth token for Aurora PostgreSQL / Aurora MySQL."""
    key = f"rds:{host}:{port}:{user}"
    cached = _cached(key)
    if cached is not None:
        return cached

    try:
        client = boto3.client("rds", region_name=region, config=_BOTO_CONFIG)
        token = client.generate_db_auth_token(
            DBHostname=host, Port=port, DBUsername=user, Region=region
        )
    except Exception as exc:  # noqa: BLE001
        raise PortalFailure(
            f"could not generate an IAM database token: {type(exc).__name__}"
        ) from exc

    return _store(key, token, _IAM_TOKEN_TTL)


def get_redshift_credentials(workgroup: str, database: str, region: str) -> dict:
    """Short-lived credentials for Redshift Serverless.

    Preferred over a stored password: no secret exists to leak or rotate.
    """
    key = f"redshift:{workgroup}:{database}"
    cached = _cached(key)
    if cached is not None:
        return cached

    try:
        client = boto3.client("redshift-serverless", region_name=region, config=_BOTO_CONFIG)
        resp = client.get_credentials(
            workgroupName=workgroup,
            dbName=database,
            durationSeconds=900,
        )
        creds = {"user": resp["dbUser"], "password": resp["dbPassword"]}
    except Exception as exc:  # noqa: BLE001
        raise PortalFailure(
            f"could not obtain Redshift credentials: {type(exc).__name__}"
        ) from exc

    return _store(key, creds, 600.0)


def env(name: str, default: str | None = None, *, required: bool = True) -> str:
    value = os.environ.get(name, default)
    if required and not value:
        raise PortalFailure(f"adapter misconfigured: {name} is not set")
    return value or ""
