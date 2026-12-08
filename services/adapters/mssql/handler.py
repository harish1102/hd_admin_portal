"""Adapter Lambda — SQL Server 2022 on EC2 Windows.

Calls the dba.* procedures only (see db/02-mssql.sql). The service account holds
EXECUTE on those procedures and nothing else: no ALTER ANY LOGIN, no db_owner.

TWO THINGS SPECIFIC TO THIS PLATFORM

1. The procedures are certificate-signed so they can perform a server-level
   ALTER LOGIN from inside a database. If a deploy re-creates a procedure
   without re-signing it, every call here starts failing with a permissions
   error that looks like a configuration problem. When that happens, re-sign.

2. SQL Server distinguishes a disabled login from a policy lockout after failed
   password attempts. Helpdesk calls both "locked". get_status returns both
   flags so the UI can say which one it actually is.

No IAM authentication exists for SQL Server, so credentials come from Secrets
Manager.
"""

from __future__ import annotations

import os
from typing import Any

import pymssql

from common.base import BaseAdapter
from common.credentials import env, get_secret
from common.errmap import raise_mapped
from common.models import AdapterRequest


class MssqlAdapter(BaseAdapter):
    platform = "mssql"
    # ALTER LOGIN ... MUST_CHANGE is supported.
    supports_must_change = True

    def _open(self) -> Any:
        secret = get_secret(env("DB_SECRET_ARN"))
        try:
            return pymssql.connect(
                server=secret.get("host", env("DB_HOST")),
                port=int(secret.get("port", os.environ.get("DB_PORT", "1433"))),
                user=secret["username"],
                password=secret["password"],
                database=secret.get("dbname", env("DB_NAME")),
                login_timeout=int(os.environ.get("DB_CONNECT_TIMEOUT", "5")),
                timeout=int(os.environ.get("DB_QUERY_TIMEOUT", "15")),
                as_dict=True,
                autocommit=False,
            )
        except pymssql.Error as exc:
            raise_mapped(str(exc), code=_code(exc), target_id=env("TARGET_ID", required=False) or "sql server target")
            raise  # pragma: no cover

    def _is_alive(self, conn: Any) -> bool:
        with conn.cursor() as cur:
            cur.execute("SELECT 1 AS alive")
            cur.fetchall()
        return True

    # ------------------------------------------------------------ operations
    def _lock(self, conn: Any, req: AdapterRequest) -> dict:
        row = self._call(conn, "dba.lock_account", {"account": req.account}, req)
        return {
            "before": row.get("before"),
            "after": row.get("after"),
            "message": f"{req.account} is now locked on {req.target_id}.",
            "detail": row,
        }

    def _unlock(self, conn: Any, req: AdapterRequest) -> dict:
        row = self._call(conn, "dba.unlock_account", {"account": req.account}, req)
        return {
            "before": row.get("before"),
            "after": row.get("after"),
            "message": f"{req.account} is now unlocked on {req.target_id}.",
            "detail": row,
        }

    def _grant_role(self, conn: Any, req: AdapterRequest) -> dict:
        role = req.require_role()
        before = self._role_summary(conn, req)
        row = self._call(
            conn,
            "dba.grant_role",
            {"account": req.account, "catalogue_name": role},
            req,
        )
        return {
            "before": before,
            "after": self._role_summary(conn, req),
            "message": f"Granted {row.get('granted', role)} to {req.account}.",
            "detail": row,
        }

    def _revoke_role(self, conn: Any, req: AdapterRequest) -> dict:
        role = req.require_role()
        before = self._role_summary(conn, req)
        row = self._call(
            conn,
            "dba.revoke_role",
            {"account": req.account, "catalogue_name": role},
            req,
        )
        return {
            "before": before,
            "after": self._role_summary(conn, req),
            "message": f"Revoked {row.get('revoked', role)} from {req.account}.",
            "detail": row,
        }

    def _reset_password(self, conn: Any, req: AdapterRequest) -> dict:
        row = self._call(
            conn,
            "dba.reset_password",
            {
                "account": req.account,
                "password": req.require_password(),
                "must_change": 1 if req.must_change else 0,
            },
            req,
        )
        return {
            "before": "previous password",
            "after": row.get("after", "temporary password set"),
            "message": (
                "Password reset. The user must choose a new one at next login."
                if req.must_change
                else "Password reset."
            ),
        }

    def _status(self, conn: Any, req: AdapterRequest) -> dict:
        row = self._call(conn, "dba.get_status", {"account": req.account}, req, commit=False)
        status = row.get("status", "unknown")
        return {
            "before": status,
            "after": status,
            "message": f"account is {status}",
            # Both are shown because helpdesk calls both situations "locked",
            # and the remedy differs.
            "detail": {
                "disabled": status == "locked",
                "policy_locked_out": bool(row.get("policy_locked_out")),
                "password_expired": bool(row.get("password_expired")),
                "must_change": bool(row.get("must_change")),
            },
        }

    # ----------------------------------------------------------------- plumbing
    def _call(
        self,
        conn: Any,
        proc: str,
        params: dict,
        req: AdapterRequest,
        *,
        commit: bool = True,
    ) -> dict:
        """Call a stored procedure with named, parameterised arguments."""
        names = list(params.keys())
        placeholders = ", ".join(f"@{n} = %({n})s" for n in names)
        sql = f"EXEC {proc} {placeholders}"
        try:
            with conn.cursor() as cur:
                cur.execute(sql, params)
                row = cur.fetchone() if cur.description else None
            if commit:
                conn.commit()
            return dict(row or {})
        except pymssql.Error as exc:
            try:
                conn.rollback()
            except pymssql.Error:
                pass
            raise_mapped(
                _text(exc), code=_code(exc), target_id=req.target_id
            )
            raise  # pragma: no cover

    def _role_summary(self, conn: Any, req: AdapterRequest) -> str:
        """Roles held, for the audit entry. Best effort."""
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT r.name AS role_name
                    FROM sys.database_role_members rm
                    JOIN sys.database_principals r
                      ON r.principal_id = rm.role_principal_id
                    JOIN sys.database_principals m
                      ON m.principal_id = rm.member_principal_id
                    WHERE m.name = %(account)s
                    ORDER BY r.name
                    """,
                    {"account": req.account},
                )
                rows = cur.fetchall() or []
            names = [r["role_name"] for r in rows]
            return ", ".join(names) if names else "no roles"
        except pymssql.Error:
            return "unknown"


def _code(exc: Exception) -> int | None:
    """pymssql raises with (number, message); the number is our THROW code."""
    try:
        value = exc.args[0]
        return int(value) if isinstance(value, int) else None
    except Exception:  # noqa: BLE001
        return None


def _text(exc: Exception) -> str:
    try:
        raw = exc.args[1]
        return raw.decode() if isinstance(raw, bytes) else str(raw)
    except Exception:  # noqa: BLE001
        return str(exc)


_adapter = MssqlAdapter()


def lambda_handler(event: dict, context: Any = None) -> dict:
    return _adapter.handle(event, context)
