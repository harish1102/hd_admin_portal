"""Error taxonomy shared by every platform adapter.

The distinction matters to the caller and to the audit log:

  PortalRefusal  a guardrail fired. The database declined, or the request was
                 never valid. NOT retryable. Recorded as 'refused'.
  PortalFailure  something broke: unreachable target, timeout, driver error.
                 Possibly retryable. Recorded as 'failed'. State unchanged.
  InvalidRequest the event itself is malformed. A bug in the caller, not a
                 helpdesk action. Recorded as 'failed'.

A refusal is never reported as a failure, and vice versa. Collapsing the two
would hide the one signal worth keeping: someone attempting to act on a
protected account.
"""

from __future__ import annotations


class AdapterError(Exception):
    """Base for everything this package raises."""

    outcome = "failed"
    retryable = False

    def __init__(self, message: str, *, before: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        # State as observed before the attempt, so the audit entry is honest
        # about what did or did not change.
        self.before = before


class PortalRefusal(AdapterError):
    """A guardrail declined the request. Expected behaviour, not an error."""

    outcome = "refused"
    retryable = False


class PortalFailure(AdapterError):
    """The operation could not be completed. Nothing was changed."""

    outcome = "failed"
    retryable = True


class InvalidRequest(AdapterError):
    """The event does not match the contract."""

    outcome = "failed"
    retryable = False
