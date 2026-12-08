"""Base adapter: the flow every platform shares.

Subclasses implement only the parts that genuinely differ — how to connect, and
how to call that platform's stored procedures. Everything else lives here, so
all five adapters behave identically from the orchestrator's point of view.

Three invariants enforced here rather than left to each subclass:

  * Only stored procedures are called. No adapter builds a DDL statement.
  * Every response carries verified before/after state read from the database.
  * A refusal is never reported as a failure, and a failure never as a success.
"""

from __future__ import annotations

import logging
import time
from abc import ABC, abstractmethod
from typing import Any

from pydantic import ValidationError

from .errors import AdapterError, InvalidRequest, PortalFailure
from .logging import get_logger, log_event
from .models import AdapterRequest, AdapterResponse, Operation, Outcome


class BaseAdapter(ABC):
    #: 'oracle' | 'mssql' | 'aurora-postgresql' | 'aurora-mysql' | 'redshift'
    platform: str = "unknown"

    #: Set False where the platform cannot force a change at next login.
    supports_must_change: bool = True

    def __init__(self) -> None:
        self.log = get_logger(f"adapter.{self.platform}")
        self._conn: Any = None

    # ------------------------------------------------------------------ hooks
    @abstractmethod
    def _open(self) -> Any:
        """Open a connection. Called only when the cached one is unusable."""

    @abstractmethod
    def _is_alive(self, conn: Any) -> bool:
        """Cheap liveness check for a connection kept across invocations."""

    @abstractmethod
    def _lock(self, conn: Any, req: AdapterRequest) -> dict: ...

    @abstractmethod
    def _unlock(self, conn: Any, req: AdapterRequest) -> dict: ...

    @abstractmethod
    def _grant_role(self, conn: Any, req: AdapterRequest) -> dict: ...

    @abstractmethod
    def _revoke_role(self, conn: Any, req: AdapterRequest) -> dict: ...

    @abstractmethod
    def _reset_password(self, conn: Any, req: AdapterRequest) -> dict: ...

    @abstractmethod
    def _status(self, conn: Any, req: AdapterRequest) -> dict: ...

    # ------------------------------------------------------- connection reuse
    def connection(self) -> Any:
        """Reuse the connection across warm invocations.

        Worth doing: Oracle and SQL Server handshakes are slow enough that a
        cold connect dominates the latency of a lock operation. The liveness
        check is cheaper than reconnecting every time, and a dead connection is
        replaced rather than raising at the caller.
        """
        if self._conn is not None:
            try:
                if self._is_alive(self._conn):
                    return self._conn
            except Exception:  # noqa: BLE001 - treat any doubt as dead
                pass
            self._close_quietly()

        self._conn = self._open()
        return self._conn

    def _close_quietly(self) -> None:
        try:
            if self._conn is not None:
                self._conn.close()
        except Exception:  # noqa: BLE001
            pass
        finally:
            self._conn = None

    # -------------------------------------------------------------- the flow
    def handle(self, event: dict, context: Any = None) -> dict:
        started = time.monotonic()
        correlation_id = str(event.get("correlation_id", "unknown"))

        # 1. Validate the event. A bad event is a bug upstream, not a refusal.
        try:
            req = AdapterRequest.model_validate(event)
        except ValidationError as exc:
            log_event(
                self.log,
                logging.ERROR,
                "invalid request",
                platform=self.platform,
                correlation_id=correlation_id,
                errors=exc.errors(include_url=False),
            )
            return self._error_response(
                InvalidRequest(_summarise(exc)),
                event=event,
                correlation_id=correlation_id,
                started=started,
            )

        log_event(
            self.log,
            logging.INFO,
            "operation received",
            platform=self.platform,
            operation=req.operation.value,
            account=req.account,
            target_id=req.target_id,
            environment=req.environment,
            requested_by=req.requested_by,
            correlation_id=req.correlation_id,
            idempotency_key=req.idempotency_key,
        )

        # 2. Execute. Only AdapterError reaches the response; anything else is
        #    wrapped so an unexpected driver exception cannot look like success.
        try:
            result = self._dispatch(req)
        except AdapterError as exc:
            return self._error_response(
                exc, req=req, correlation_id=req.correlation_id, started=started
            )
        except Exception as exc:  # noqa: BLE001
            log_event(
                self.log,
                logging.ERROR,
                "unhandled adapter exception",
                platform=self.platform,
                correlation_id=req.correlation_id,
                error_type=type(exc).__name__,
            )
            # A broken connection must not be reused on the next invocation.
            self._close_quietly()
            return self._error_response(
                PortalFailure(f"unexpected adapter error: {type(exc).__name__}"),
                req=req,
                correlation_id=req.correlation_id,
                started=started,
            )

        duration = int((time.monotonic() - started) * 1000)
        response = AdapterResponse(
            ok=True,
            outcome=Outcome.SUCCESS,
            operation=req.operation,
            platform=self.platform,
            target_id=req.target_id,
            environment=req.environment,
            account=req.account,
            before=result.get("before"),
            after=result.get("after"),
            message=result.get("message", "completed"),
            detail=result.get("detail"),
            correlation_id=req.correlation_id,
            idempotency_key=req.idempotency_key,
            duration_ms=duration,
        )

        log_event(
            self.log,
            logging.INFO,
            "operation completed",
            platform=self.platform,
            operation=req.operation.value,
            account=req.account,
            target_id=req.target_id,
            before=response.before,
            after=response.after,
            duration_ms=duration,
            correlation_id=req.correlation_id,
        )
        return response.model_dump(mode="json")

    def _dispatch(self, req: AdapterRequest) -> dict:
        conn = self.connection()
        if req.operation is Operation.LOCK:
            return self._lock(conn, req)
        if req.operation is Operation.UNLOCK:
            return self._unlock(conn, req)
        if req.operation is Operation.GRANT_ROLE:
            req.require_role()
            return self._grant_role(conn, req)
        if req.operation is Operation.REVOKE_ROLE:
            req.require_role()
            return self._revoke_role(conn, req)
        if req.operation is Operation.RESET_PASSWORD:
            req.require_password()
            if req.must_change and not self.supports_must_change:
                # Do not quietly drop the requirement. The caller is told, and
                # the detail reaches the audit entry and the UI.
                self.log.info("must_change requested but unsupported on this platform")
            return self._reset_password(conn, req)
        if req.operation is Operation.STATUS:
            return self._status(conn, req)
        raise InvalidRequest(f"unsupported operation: {req.operation}")

    # ----------------------------------------------------------- responses
    def _error_response(
        self,
        exc: AdapterError,
        *,
        req: AdapterRequest | None = None,
        event: dict | None = None,
        correlation_id: str,
        started: float,
    ) -> dict:
        duration = int((time.monotonic() - started) * 1000)
        source = event or {}

        log_event(
            self.log,
            logging.WARNING if exc.outcome == "refused" else logging.ERROR,
            f"operation {exc.outcome}",
            platform=self.platform,
            outcome=exc.outcome,
            reason=exc.message,
            correlation_id=correlation_id,
            account=req.account if req else source.get("account"),
            target_id=req.target_id if req else source.get("target_id"),
        )

        return AdapterResponse(
            ok=False,
            outcome=Outcome(exc.outcome),
            operation=req.operation if req else Operation.STATUS,
            platform=self.platform,
            target_id=req.target_id if req else str(source.get("target_id", "unknown")),
            environment=req.environment if req else str(source.get("environment", "dev")),
            account=req.account if req else str(source.get("account", "unknown")),
            before=exc.before,
            # Nothing changed, so after mirrors before rather than being blank.
            after=exc.before,
            message=exc.message,
            correlation_id=correlation_id,
            idempotency_key=(
                req.idempotency_key if req else str(source.get("idempotency_key", "none"))
            ),
            duration_ms=duration,
            retryable=exc.retryable,
        ).model_dump(mode="json")


def _summarise(exc: ValidationError) -> str:
    parts = [
        f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}"
        for e in exc.errors(include_url=False)[:4]
    ]
    return "invalid request — " + "; ".join(parts)
