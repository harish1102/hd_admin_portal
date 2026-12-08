"""Request and response contracts.

Shared by all five adapters so the orchestration layer sees one shape
regardless of which platform handled the call.
"""

from __future__ import annotations

import re
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

# Deliberately strict. The database validates the name again inside the stored
# procedure, but rejecting here avoids a pointless round trip and keeps anything
# odd out of the logs.
ACCOUNT_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_.\-]{2,62}$")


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


class AdapterRequest(BaseModel):
    """One operation against one account on one target."""

    # Reject unknown fields rather than ignoring them: a typo in the
    # orchestration layer should fail loudly, not silently do the wrong thing.
    model_config = ConfigDict(extra="forbid")

    operation: Operation
    account: str
    target_id: str = Field(min_length=3, max_length=64)
    environment: str = Field(pattern="^(dev|test|prod)$")

    # Required for grant_role / revoke_role.
    catalogue_role: str | None = Field(default=None, max_length=64)

    # Required for reset_password. SecretStr keeps it out of repr(), str() and
    # any accidental log line or exception message.
    password: SecretStr | None = None
    must_change: bool = True

    # Supplied by the orchestrator. Makes a retry safe to replay.
    idempotency_key: str = Field(min_length=8, max_length=128)
    correlation_id: str = Field(min_length=8, max_length=128)
    requested_by: str = Field(min_length=3, max_length=128)

    @field_validator("account")
    @classmethod
    def _check_account(cls, v: str) -> str:
        if not ACCOUNT_NAME.match(v):
            raise ValueError(f"account name not in an accepted format: {v!r}")
        return v

    def require_role(self) -> str:
        if not self.catalogue_role:
            raise ValueError(f"{self.operation.value} requires catalogue_role")
        return self.catalogue_role

    def require_password(self) -> str:
        if self.password is None:
            raise ValueError("reset_password requires password")
        return self.password.get_secret_value()


class AdapterResponse(BaseModel):
    """What every adapter returns, success or not."""

    ok: bool
    outcome: Outcome
    operation: Operation
    platform: str
    target_id: str
    environment: str
    account: str

    # Verified state, read back from the database rather than assumed.
    before: str | None = None
    after: str | None = None

    message: str
    detail: dict | None = None

    correlation_id: str
    idempotency_key: str
    duration_ms: int
    retryable: bool = False
