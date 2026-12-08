"""Shared contracts between the API, the state machine and the audit writer.

The adapters carry their own copy in services/adapters/common/models.py because
each Lambda package must be self-contained. Keep the two in step; the contract
test in tests/unit/test_contracts.py asserts they have not drifted.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

ACCOUNT_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_.\-]{2,62}$")

# Application-side copy of the deny-list. The database enforces its own, which
# is the real control — this one exists to fail fast and to keep protected names
# out of the queue and the logs.
PROTECTED_ACCOUNTS = frozenset(
    {
        "sys", "system", "sysman", "sysbackup", "sysdg", "syskm", "dbsnmp",
        "outln", "xdb", "anonymous", "audsys", "ctxsys", "dvsys", "wmsys",
        "sa", "public", "guest",
        "postgres", "rdsadmin", "rdsrepladmin", "rds_superuser", "awsuser",
        "root", "admin", "mysql.sys", "mysql.session", "mysql.infoschema",
        "rdsdb", "superuser",
        "dba_portal", "dba_portal_svc", "dba_portal_owner", "portal_cert_login",
    }
)

PROTECTED_PREFIXES = ("svc_", "rds", "pg_", "c##", "##", "mysql.", "nt ", "builtin\\",
                      "iam:", "iamr:")


def is_protected(account: str) -> bool:
    name = account.strip().lower()
    if name in PROTECTED_ACCOUNTS:
        return True
    return any(name.startswith(p) for p in PROTECTED_PREFIXES)


class Operation(str, Enum):
    LOCK = "lock"
    UNLOCK = "unlock"
    GRANT_ROLE = "grant_role"
    REVOKE_ROLE = "revoke_role"
    RESET_PASSWORD = "reset_password"
    STATUS = "status"


class Outcome(str, Enum):
    SUCCESS = "success"
    REFUSED = "refused"
    FAILED = "failed"


class Capability(str, Enum):
    """Portal capabilities, derived from Entra group membership."""

    ACT = "act"          # lock / unlock / grant / revoke / reset
    APPROVE = "approve"  # unused in phase 1 (R2: no approval gate)
    AUDIT = "audit"      # read the full audit trail


GROUP_CAPABILITIES: dict[str, frozenset[Capability]] = {
    "ENT-APP-DBPORTAL-HLP": frozenset({Capability.ACT}),
    "ENT-APP-DBPORTAL-DBA": frozenset(
        {Capability.ACT, Capability.APPROVE, Capability.AUDIT}
    ),
    "ENT-APP-DBPORTAL-AUD": frozenset({Capability.AUDIT}),
}


class TargetOperation(BaseModel):
    """One operation against one account on one target."""

    model_config = ConfigDict(extra="forbid")

    operation: Operation
    account: str
    target_id: str
    environment: str = Field(pattern="^(dev|test|prod)$")
    catalogue_role: str | None = None
    password: SecretStr | None = None
    must_change: bool = True
    idempotency_key: str
    correlation_id: str
    requested_by: str

    @field_validator("account")
    @classmethod
    def _account_format(cls, v: str) -> str:
        if not ACCOUNT_NAME.match(v):
            raise ValueError(f"account name not in an accepted format: {v!r}")
        return v


class PortalRequest(BaseModel):
    """What the browser submits. One account, one or many targets.

    Bulk is the normal case, not an edge case: one person exists on up to 15
    targets and a password-expiry sweep locks them on several at once.
    """

    model_config = ConfigDict(extra="forbid")

    operation: Operation
    account: str = Field(min_length=3, max_length=64)
    target_ids: list[str] = Field(min_length=1, max_length=20)
    catalogue_role: str | None = Field(default=None, max_length=64)
    password: SecretStr | None = None
    must_change: bool = True
    # Set by the helpdesk member in the UI. Recorded, not trusted.
    identity_verified: bool = False

    @field_validator("account")
    @classmethod
    def _account_format(cls, v: str) -> str:
        if not ACCOUNT_NAME.match(v):
            raise ValueError(f"account name not in an accepted format: {v!r}")
        return v

    @field_validator("target_ids")
    @classmethod
    def _unique_targets(cls, v: list[str]) -> list[str]:
        if len(set(v)) != len(v):
            raise ValueError("target_ids contains duplicates")
        return v


class TargetResult(BaseModel):
    """Per-target outcome. A bulk request returns one of these per target."""

    target_id: str
    platform: str
    environment: str
    outcome: Outcome
    before: str | None = None
    after: str | None = None
    message: str
    retryable: bool = False


class RequestRecord(BaseModel):
    """Stored state for one portal request."""

    request_id: str
    idempotency_key: str
    correlation_id: str
    operation: Operation
    account: str
    requested_by: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    status: str = "queued"  # queued | running | complete
    results: list[TargetResult] = Field(default_factory=list)

    def summary(self) -> str:
        ok = sum(1 for r in self.results if r.outcome is Outcome.SUCCESS)
        bad = len(self.results) - ok
        return f"{ok} succeeded, {bad} did not"


class AuditEntry(BaseModel):
    """One row per target action. Written once, never updated.

    The password is deliberately absent. If it were here, every auditor would
    effectively hold user credentials.
    """

    model_config = ConfigDict(extra="forbid")

    audit_id: str
    at: datetime
    actor: str
    action: str
    account: str
    target_id: str
    environment: str
    platform: str
    before: str | None
    after: str | None
    outcome: Outcome
    detail: str | None = None
    correlation_id: str
    request_id: str
