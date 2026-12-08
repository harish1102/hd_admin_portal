"""Adapter Lambda — Aurora PostgreSQL 16.

Calls the dba.* SECURITY DEFINER functions only (see db/03-aurora-postgresql.sql).
The service account holds EXECUTE on those functions and nothing else: no
CREATEROLE, no rds_superuser.

TWO THINGS SPECIFIC TO THIS PLATFORM

1. There is no account-lock primitive. "Locked" means NOLOGIN, and the stored
   function also terminates existing sessions — otherwise a locked user keeps
   working until they disconnect.

2. There is no force-change-at-next-login. reset_password sets VALID UNTIL
   instead, so a temporary password expires rather than lingering. The response
   says so explicitly rather than implying the stronger behaviour.

Uses IAM database authentication, so no password is stored anywhere.
"""

from __future__ import annotations

import json
import os
from typing import Any

import psycopg
from psycopg.rows import dict_row

from common.base import BaseAdapter
from common.credentials import env, get_rds_iam_token
from common.errmap import raise_mapped
from common.models import AdapterRequest


class AuroraPostgresAdapter(BaseAdapter):
    platform = "aurora-postgresql"
    # PostgreSQL cannot force a password change at next login.
    supports_must_change = False

    def _open(self) -> Any:
        host = env("DB_HOST")
        port = int(os.environ.get("DB_PORT", "5432"))
        user = env("DB_USER")  # dba_portal_svc
        token = get_rds_iam_token(host, port, user, env("AWS_REGION"))

        try:
            return psycopg.connect(
                host=host,
                port=port,
                user=user,
                password=token,
                dbname=env("DB_NAME"),
                # Aurora requires TLS; verify-full needs the RDS CA bundle in
                # the package. Do not downgrade this to 'require' — that
                # encrypts without authenticating the server.
                sslmode=os.environ.get("DB_SSLMODE", "verify-full"),
                sslrootcert=os.environ.get("DB_SSLROOTCERT", "/opt/rds-ca-bundle.pem"),
                connect_timeout=int(os.environ.get("DB_CONNECT_TIMEOUT", "5")),
                row_factory=dict_row,
                autocommit=False,
            )
        except psycopg.Error as exc:
            raise_mapped(
                str(exc),
                sqlstate=getattr(exc, "sqlstate", None),
                target_id=env("TARGET_ID", required=False) or "aurora postgresql target",
            )
            raise  # pragma: no cover

    def _is_alive(self, conn: Any) -> bool:
        if conn.closed:
            return False
        with conn.cursor() as cur:
            cur.execute("SELECT 1")
            cur.fetchone()
        return True

    # ------------------------------------------------------------ operations
    def _lock(self, conn: Any, req: AdapterRequest) -> dict:
        payload = self._call(conn, "dba.lock_account(%s)", (req.account,), req)
        killed = payload.get("sessions_terminated", 0)
        message = f"{req.account} is now locked on {req.target_id}."
        if killed:
            message += f" {killed} active session(s) terminated."
        return {
            "before": payload.get("before"),
            "after": payload.get("after"),
            "message": message,
            "detail": payload,
        }

    def _unlock(self, conn: Any, req: AdapterRequest) -> dict:
        payload = self._call(conn, "dba.unlock_account(%s)", (req.account,), req)
        return {
            "before": payload.get("before"),
            "after": payload.get("after"),
            "message": f"{req.account} is now unlocked on {req.target_id}.",
            "detail": payload,
        }

    def _grant_role(self, conn: Any, req: AdapterRequest) -> dict:
        role = req.require_role()
        before = self._role_summary(conn, req)
        payload = self._call(
            conn, "dba.grant_role(%s, %s)", (req.account, role), req
        )
        return {
            "before": before,
            "after": self._role_summary(conn, req),
            "message": f"Granted {payload.get('granted', role)} to {req.account}.",
            "detail": payload,
        }

    def _revoke_role(self, conn: Any, req: AdapterRequest) -> dict:
        role = req.require_role()
        before = self._role_summary(conn, req)
        payload = self._call(
            conn, "dba.revoke_role(%s, %s)", (req.account, role), req
        )
        return {
            "before": before,
            "after": self._role_summary(conn, req),
            "message": f"Revoked {payload.get('revoked', role)} from {req.account}.",
            "detail": payload,
        }

    def _reset_password(self, conn: Any, req: AdapterRequest) -> dict:
        valid_hours = int(os.environ.get("TEMP_PASSWORD_VALID_HOURS", "24"))
        payload = self._call(
            conn,
            "dba.reset_password(%s, %s, %s)",
            (req.account, req.require_password(), valid_hours),
            req,
        )
        return {
            "before": "previous password",
            "after": "temporary password set",
            # Stated plainly. Claiming "must change at next login" here would be
            # false, and the helpdesk member would tell the user something wrong.
            "message": (
                f"Password reset. Aurora PostgreSQL cannot force a change at next "
                f"login, so this password expires after {valid_hours} hours instead."
            ),
            "detail": payload,
        }

    def _status(self, conn: Any, req: AdapterRequest) -> dict:
        payload = self._call(
            conn, "dba.get_status(%s)", (req.account,), req, commit=False
        )
        status = payload.get("status", "unknown")
        return {
            "before": status,
            "after": status,
            "message": f"account is {status}",
            "detail": payload,
        }

    # ----------------------------------------------------------------- plumbing
    def _call(
        self,
        conn: Any,
        fn_sql: str,
        args: tuple,
        req: AdapterRequest,
        *,
        commit: bool = True,
    ) -> dict:
        before = self._safe_status(conn, req)
        try:
            with conn.cursor() as cur:
                cur.execute(f"SELECT {fn_sql} AS result", args)
                row = cur.fetchone()
            if commit:
                conn.commit()
        except psycopg.Error as exc:
            conn.rollback()
            raise_mapped(
                _diag(exc),
                sqlstate=getattr(exc, "sqlstate", None),
                before=before,
                target_id=req.target_id,
            )
            raise  # pragma: no cover

        value = (row or {}).get("result")
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except ValueError:
                value = {"raw": value}
        return value if isinstance(value, dict) else {}

    def _safe_status(self, conn: Any, req: AdapterRequest) -> str | None:
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT dba.get_status(%s) AS result", (req.account,))
                row = cur.fetchone()
            payload = (row or {}).get("result") or {}
            if isinstance(payload, str):
                payload = json.loads(payload)
            return payload.get("status")
        except Exception:  # noqa: BLE001
            conn.rollback()
            return None

    def _role_summary(self, conn: Any, req: AdapterRequest) -> str:
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT g.rolname AS role_name
                      FROM pg_auth_members a
                      JOIN pg_roles m ON m.oid = a.member
                      JOIN pg_roles g ON g.oid = a.roleid
                     WHERE m.rolname = %s
                     ORDER BY g.rolname
                    """,
                    (req.account,),
                )
                rows = cur.fetchall() or []
            names = [r["role_name"] for r in rows]
            return ", ".join(names) if names else "no roles"
        except psycopg.Error:
            conn.rollback()
            return "unknown"


def _diag(exc: Exception) -> str:
    """Prefer the server's message over the driver's wrapper text."""
    diag = getattr(exc, "diag", None)
    return (getattr(diag, "message_primary", None) or str(exc)) if diag else str(exc)


_adapter = AuroraPostgresAdapter()


def lambda_handler(event: dict, context: Any = None) -> dict:
    return _adapter.handle(event, context)
