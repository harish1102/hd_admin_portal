"""Adapter Lambda — Aurora MySQL 8.0 (Aurora v3).

Calls the dba_portal.* procedures only (see db/04-aurora-mysql.sql). The service
account holds EXECUTE on those procedures and nothing else: no CREATE USER, no
SUPER, nothing on mysql.*.

TWO THINGS SPECIFIC TO THIS PLATFORM

1. Accounts are user@host pairs. 'spatel'@'%' and 'spatel'@'10.0.%' are
   different accounts. The stored procedure acts only on the '%' form and
   refuses when several host entries exist, so this adapter never has to guess
   which one the helpdesk member meant.

2. Requires MySQL 8.0. ACCOUNT LOCK and CREATE ROLE do not exist in 5.7, so on
   Aurora MySQL v2 none of this works.

Uses IAM database authentication, so no password is stored.
"""

from __future__ import annotations

import os
from typing import Any

import pymysql
from pymysql.cursors import DictCursor

from common.base import BaseAdapter
from common.credentials import env, get_rds_iam_token
from common.errmap import raise_mapped
from common.models import AdapterRequest


class AuroraMysqlAdapter(BaseAdapter):
    platform = "aurora-mysql"
    # ALTER USER ... PASSWORD EXPIRE is supported on 8.0.
    supports_must_change = True

    def _open(self) -> Any:
        host = env("DB_HOST")
        port = int(os.environ.get("DB_PORT", "3306"))
        user = env("DB_USER")  # dba_portal_svc
        token = get_rds_iam_token(host, port, user, env("AWS_REGION"))

        try:
            return pymysql.connect(
                host=host,
                port=port,
                user=user,
                password=token,
                database=os.environ.get("DB_NAME", "dba_portal"),
                # IAM authentication over MySQL requires TLS. Verifying the
                # certificate is the point; 'ssl': {} would encrypt without
                # authenticating the server.
                ssl={"ca": os.environ.get("DB_SSLROOTCERT", "/opt/rds-ca-bundle.pem")},
                connect_timeout=int(os.environ.get("DB_CONNECT_TIMEOUT", "5")),
                read_timeout=int(os.environ.get("DB_QUERY_TIMEOUT", "15")),
                write_timeout=int(os.environ.get("DB_QUERY_TIMEOUT", "15")),
                cursorclass=DictCursor,
                autocommit=False,
            )
        except pymysql.Error as exc:
            raise_mapped(
                _text(exc),
                sqlstate=_sqlstate(exc),
                target_id=env("TARGET_ID", required=False) or "aurora mysql target",
            )
            raise  # pragma: no cover

    def _is_alive(self, conn: Any) -> bool:
        # reconnect=False: a silent reconnect would hide a dead connection and
        # the next statement would fail mid-operation instead.
        conn.ping(reconnect=False)
        return True

    # ------------------------------------------------------------ operations
    def _lock(self, conn: Any, req: AdapterRequest) -> dict:
        row = self._call(conn, "dba_portal.lock_account", (req.account,), req)
        pending = row.get("sessions_to_terminate", "none")
        message = f"{req.account} is now locked on {req.target_id}."
        if pending and pending != "none":
            # ACCOUNT LOCK blocks new connections only. The procedure reports
            # the live session ids; killing them needs the CONNECTION_ADMIN
            # privilege, which this service account deliberately lacks.
            message += (
                f" Note: existing session(s) {pending} remain open until they"
                " disconnect."
            )
        return {
            "before": row.get("before"),
            "after": row.get("after"),
            "message": message,
            "detail": row,
        }

    def _unlock(self, conn: Any, req: AdapterRequest) -> dict:
        row = self._call(conn, "dba_portal.unlock_account", (req.account,), req)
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
            conn, "dba_portal.grant_role", (req.account, role), req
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
            conn, "dba_portal.revoke_role", (req.account, role), req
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
            "dba_portal.reset_password",
            (req.account, req.require_password(), 1 if req.must_change else 0),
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
        row = self._call(
            conn, "dba_portal.get_status", (req.account,), req, commit=False
        )
        status = row.get("status", "unknown")
        return {
            "before": status,
            "after": status,
            "message": f"account is {status}",
            "detail": row,
        }

    # ----------------------------------------------------------------- plumbing
    def _call(
        self,
        conn: Any,
        proc: str,
        args: tuple,
        req: AdapterRequest,
        *,
        commit: bool = True,
    ) -> dict:
        placeholders = ", ".join(["%s"] * len(args))
        sql = f"CALL {proc}({placeholders})"
        try:
            with conn.cursor() as cur:
                cur.execute(sql, args)
                row = cur.fetchone()
                # A CALL can leave extra result sets queued; draining them
                # avoids 'Commands out of sync' on the next statement.
                while cur.nextset():
                    pass
            if commit:
                conn.commit()
            return dict(row or {})
        except pymysql.Error as exc:
            try:
                conn.rollback()
            except pymysql.Error:
                pass
            raise_mapped(
                _text(exc), sqlstate=_sqlstate(exc), target_id=req.target_id
            )
            raise  # pragma: no cover

    def _role_summary(self, conn: Any, req: AdapterRequest) -> str:
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT from_user AS role_name
                      FROM mysql.role_edges
                     WHERE to_user = %s
                     ORDER BY from_user
                    """,
                    (req.account,),
                )
                rows = cur.fetchall() or []
            names = [r["role_name"] for r in rows]
            return ", ".join(names) if names else "no roles"
        except pymysql.Error:
            # The service account has no rights on mysql.*, so this is expected
            # to fail in a correctly locked-down deployment.
            return "unknown"


def _sqlstate(exc: Exception) -> str | None:
    """MySQL SIGNAL SQLSTATE values arrive embedded in the message text.

    PyMySQL surfaces (errno, message) and an unhandled SIGNAL is errno 1644,
    which carries no distinguishing information. Phase 0 action: replace this
    with an agreed numeric prefix emitted by every procedure.
    """
    text = _text(exc)
    for state in ("45001", "45002", "45003", "45004", "45005", "45006"):
        if state in text:
            return state
    return None


def _text(exc: Exception) -> str:
    try:
        return str(exc.args[1])
    except Exception:  # noqa: BLE001
        return str(exc)


_adapter = AuroraMysqlAdapter()


def lambda_handler(event: dict, context: Any = None) -> dict:
    return _adapter.handle(event, context)
