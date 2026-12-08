"""Translating database errors into refusals and failures.

The stored procedures raise with platform-specific codes. Oracle gives
ORA-20001..20005, SQL Server THROW 50001..50005, PostgreSQL SQLSTATEs.
MySQL and Redshift are the awkward ones: a SIGNAL or RAISE arrives with a
generic code, so the message text is all there is to go on.

Message matching is fragile and I would rather not rely on it. Phase 0 action:
agree one numeric code vocabulary across all five platforms and have each
procedure emit it as a prefix, for example 'PORTAL-1001: ...'. Then this module
becomes a lookup and the keyword list below can go.
"""

from __future__ import annotations

from .errors import PortalFailure, PortalRefusal

# Shared vocabulary. Same meaning on every platform.
REFUSAL_CODES: dict[int, str] = {
    20001: "protected_account",
    20002: "account_not_found",
    20003: "role_not_catalogued",
    20004: "password_policy",
    20005: "invalid_account_name",
    20006: "ambiguous_account",
    # SQL Server uses the 50000 range for the same conditions.
    50001: "protected_account",
    50002: "account_not_found",
    50003: "role_not_catalogued",
    50004: "password_policy",
    50005: "invalid_account_name",
    50006: "ambiguous_account",
}

# PostgreSQL and Redshift raise with these SQLSTATEs.
REFUSAL_SQLSTATES: dict[str, str] = {
    "42501": "protected_account",     # insufficient_privilege
    "42704": "account_not_found",     # undefined_object
    "22023": "invalid_parameter",     # invalid_parameter_value
    "45001": "protected_account",     # MySQL SIGNAL
    "45002": "account_not_found",
    "45003": "role_not_catalogued",
    "45004": "password_policy",
    "45005": "invalid_account_name",
    "45006": "ambiguous_account",
}

# Last resort, when the driver exposes neither a usable code nor a SQLSTATE.
_KEYWORDS: tuple[tuple[str, str], ...] = (
    ("is protected", "protected_account"),
    ("out of scope", "protected_account"),
    ("does not exist", "account_not_found"),
    ("not in the catalogue", "role_not_catalogued"),
    ("password must", "password_policy"),
    ("invalid account name", "invalid_account_name"),
    ("multiple hosts", "ambiguous_account"),
    ("nothing to lock", "account_not_found"),
)

# Conditions that mean the target is unreachable rather than refusing.
_FAILURE_KEYWORDS: tuple[str, ...] = (
    "timeout",
    "timed out",
    "could not connect",
    "connection refused",
    "no route to host",
    "server closed the connection",
    "ssl",
    "network",
    "tns",
    "login timeout",
)


def classify(
    message: str,
    *,
    code: int | None = None,
    sqlstate: str | None = None,
) -> str | None:
    """Return a refusal reason, or None if this is not a refusal."""
    if code is not None and code in REFUSAL_CODES:
        return REFUSAL_CODES[code]
    if sqlstate and sqlstate in REFUSAL_SQLSTATES:
        return REFUSAL_SQLSTATES[sqlstate]

    lowered = (message or "").lower()
    for needle, reason in _KEYWORDS:
        if needle in lowered:
            return reason
    return None


def raise_mapped(
    message: str,
    *,
    code: int | None = None,
    sqlstate: str | None = None,
    before: str | None = None,
    target_id: str = "",
) -> None:
    """Re-raise a driver error as either a refusal or a failure."""
    reason = classify(message, code=code, sqlstate=sqlstate)
    if reason:
        raise PortalRefusal(_clean(message), before=before)

    lowered = (message or "").lower()
    if any(k in lowered for k in _FAILURE_KEYWORDS):
        raise PortalFailure(
            f"could not reach {target_id}: {_clean(message)}. No change was made.",
            before=before,
        )

    # Unknown errors are failures, never silent successes.
    raise PortalFailure(
        f"unexpected database error on {target_id}: {_clean(message)}", before=before
    )


def _clean(message: str) -> str:
    """Trim driver noise so the helpdesk sees one readable sentence."""
    text = " ".join((message or "").split())
    # Oracle appends the failing statement and a PL/SQL stack after a newline.
    for marker in ("ORA-06512", "ORA-06510", "JDBC", "Help:"):
        idx = text.find(marker)
        if idx > 0:
            text = text[:idx]
    return text.strip().rstrip(".")[:500] or "no detail provided by the database"
