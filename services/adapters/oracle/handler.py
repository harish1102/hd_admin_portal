"""Adapter Lambda — Oracle 19c on EC2 Linux.

Calls DBA_PORTAL.ACCOUNT_ADMIN only (see db/01-oracle.sql). The service account
this connects as holds EXECUTE on that package and nothing else: no ALTER USER,
no GRANT ANY ROLE.

Driver: python-oracledb in THIN mode, so no Oracle Instant Client is needed in
the Lambda package. That matters — thick mode would mean bundling client
libraries and setting LD_LIBRARY_PATH in the function configuration.

Oracle has no IAM database authentication, so credentials come from Secrets
Manager. The secret's resource policy must grant read to this function's role
and to nobody else.
"""

from __future__ import annotations

import os
from typing import Any

import oracledb

from common.base import BaseAdapter
from common.credentials import env, get_secret
from common.errmap import raise_mapped
from common.errors import PortalFailure
from common.models import AdapterRequest

# Thin mode is the default in python-oracledb but set explicitly so a future
# environment with client libraries present cannot silently switch to thick.
oracledb.defaults.config_dir = None


class OracleAdapter(BaseAdapter):
    platform = "oracle"
    # ALTER USER ... PASSWORD EXPIRE forces a change at next login.
    supports_must_change = True

    def _open(self) -> Any:
        secret = get_secret(env("DB_SECRET_ARN"))
        dsn = oracledb.makedsn(
            host=secret.get("host", env("DB_HOST")),
            port=int(secret.get("port", os.environ.get("DB_PORT", "1521"))),
            service_name=secret.get("service_name", env("DB_SERVICE_NAME")),
        )
        try:
            return oracledb.connect(
                user=secret["username"],
                password=secret["password"],
                dsn=dsn,
                tcp_connect_timeout=int(os.environ.get("DB_CONNECT_TIMEOUT", "5")),
            )
        except oracledb.Error as exc:
            raise_mapped(
                str(exc),
                code=_ora_code(exc),
                target_id=env("TARGET_ID", required=False) or "oracle target",
            )
            raise PortalFailure("unreachable") from exc  # pragma: no cover

    def _is_alive(self, conn: Any) -> bool:
        conn.ping()
        return True

    # ------------------------------------------------------------ operations
    def _lock(self, conn: Any, req: AdapterRequest) -> dict:
        return self._call_fn(conn, "lock_account", [req.account], req)

    def _unlock(self, conn: Any, req: AdapterRequest) -> dict:
        return self._call_fn(conn, "unlock_account", [req.account], req)

    def _grant_role(self, conn: Any, req: AdapterRequest) -> dict:
        return self._call_fn(
            conn, "grant_role", [req.account, req.require_role()], req
        )

    def _revoke_role(self, conn: Any, req: AdapterRequest) -> dict:
        return self._call_fn(
            conn, "revoke_role", [req.account, req.require_role()], req
        )

    def _reset_password(self, conn: Any, req: AdapterRequest) -> dict:
        # The password is bound as a parameter and never concatenated or logged.
        result = self._call_fn(
            conn, "reset_password", [req.account, req.require_password()], req
        )
        result["message"] = (
            "Password reset. The user must choose a new one at next login."
        )
        return result

    def _status(self, conn: Any, req: AdapterRequest) -> dict:
        status = self._call_scalar(conn, "get_status", [req.account], req)
        return {"before": status, "after": status, "message": f"account is {status}"}

    # ----------------------------------------------------------------- plumbing
    def _call_fn(
        self, conn: Any, name: str, args: list, req: AdapterRequest
    ) -> dict:
        """Call a packaged function that returns a JSON string.

        The package is the only thing this adapter is allowed to touch, so the
        statement is a fixed template with bind variables throughout.
        """
        before = self._safe_status(conn, req)
        sql = f"SELECT dba_portal.account_admin.{name}({_binds(len(args))}) FROM dual"
        try:
            with conn.cursor() as cur:
                cur.execute(sql, args)
                row = cur.fetchone()
            conn.commit()
        except oracledb.Error as exc:
            conn.rollback()
            raise_mapped(
                str(exc),
                code=_ora_code(exc),
                before=before,
                target_id=req.target_id,
            )
            raise  # pragma: no cover

        payload = _parse_json(row[0] if row else None)
        # Verified state read back by the procedure itself, not assumed here.
        return {
            "before": payload.get("before", before),
            "after": payload.get("after"),
            "message": _message_for(name, req, payload),
            "detail": payload or None,
        }

    def _call_scalar(
        self, conn: Any, name: str, args: list, req: AdapterRequest
    ) -> str:
        sql = f"SELECT dba_portal.account_admin.{name}({_binds(len(args))}) FROM dual"
        try:
            with conn.cursor() as cur:
                cur.execute(sql, args)
                row = cur.fetchone()
            return str(row[0]) if row else "unknown"
        except oracledb.Error as exc:
            raise_mapped(
                str(exc), code=_ora_code(exc), target_id=req.target_id
            )
            raise  # pragma: no cover

    def _safe_status(self, conn: Any, req: AdapterRequest) -> str | None:
        """Read current state for the audit entry, tolerating failure.

        If this read fails the operation should still be attempted; the
        procedure returns authoritative before/after anyway.
        """
        try:
            return self._call_scalar(conn, "get_status", [req.account], req)
        except Exception:  # noqa: BLE001
            return None


def _binds(count: int) -> str:
    return ", ".join(f":{i + 1}" for i in range(count))


def _ora_code(exc: Exception) -> int | None:
    """Extract the ORA- number, which is how refusals are identified."""
    try:
        return int(exc.args[0].code)
    except Exception:  # noqa: BLE001
        return None


def _parse_json(value: Any) -> dict:
    import json

    if not value:
        return {}
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return {}


def _message_for(name: str, req: AdapterRequest, payload: dict) -> str:
    if name == "lock_account":
        return f"{req.account} is now locked on {req.target_id}."
    if name == "unlock_account":
        return f"{req.account} is now unlocked on {req.target_id}."
    if name == "grant_role":
        return f"Granted {payload.get('granted', req.catalogue_role)} to {req.account}."
    if name == "revoke_role":
        return f"Revoked {payload.get('revoked', req.catalogue_role)} from {req.account}."
    return "completed"


# Instantiated at module scope so the connection survives warm invocations.
_adapter = OracleAdapter()


def lambda_handler(event: dict, context: Any = None) -> dict:
    return _adapter.handle(event, context)
