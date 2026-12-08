"""Adapter Lambda — Redshift Serverless.

Calls the dba.* procedures only (see db/05-redshift.sql). Credentials come from
redshift-serverless:GetCredentials, so no password is stored anywhere.

THIS IS THE WEAKEST OF THE FIVE ADAPTERS, by platform constraint rather than by
choice. Three things the caller must understand:

1. NO ACCOUNT LOCK EXISTS. "Lock" is implemented as CONNECTION LIMIT 0, which
   blocks new connections but neither terminates existing ones nor prevents
   authentication. The response says which mechanism was used so the audit
   trail does not overstate it.

2. NO PASSWORD EXPIRY AT ALL. Unlike PostgreSQL there is not even a VALID UNTIL
   fallback, so a temporary password here remains valid indefinitely. The
   recommended fix is to stop using Redshift passwords for people entirely and
   rely on federation.

3. FEDERATED USERS MAY NOT EXIST LOCALLY. IAM and Entra identities are often not
   local Redshift users, so there is nothing to act on. That is a refusal with
   an explanation, never a silent success.
"""

from __future__ import annotations

import os
import re
from typing import Any

import redshift_connector

from common.base import BaseAdapter
from common.credentials import env, get_redshift_credentials
from common.errmap import raise_mapped
from common.errors import PortalRefusal
from common.models import AdapterRequest

# Federated principals arrive in these forms and have no local account.
_FEDERATED_PREFIX = re.compile(r"^(iam:|iamr:|iam_role:)", re.IGNORECASE)


class RedshiftAdapter(BaseAdapter):
    platform = "redshift"
    # Redshift has no force-change-at-next-login and no password expiry.
    supports_must_change = False

    def _open(self) -> Any:
        workgroup = env("REDSHIFT_WORKGROUP")
        database = env("DB_NAME")
        creds = get_redshift_credentials(workgroup, database, env("AWS_REGION"))

        try:
            return redshift_connector.connect(
                host=env("DB_HOST"),
                port=int(os.environ.get("DB_PORT", "5439")),
                database=database,
                user=creds["user"],
                password=creds["password"],
                ssl=True,
                sslmode=os.environ.get("DB_SSLMODE", "verify-full"),
                timeout=int(os.environ.get("DB_CONNECT_TIMEOUT", "10")),
            )
        except Exception as exc:  # noqa: BLE001 - driver raises broad types
            raise_mapped(
                str(exc),
                target_id=env("TARGET_ID", required=False) or "redshift target",
            )
            raise  # pragma: no cover

    def _is_alive(self, conn: Any) -> bool:
        with conn.cursor() as cur:
            cur.execute("SELECT 1")
            cur.fetchall()
        return True

    # ------------------------------------------------------------ operations
    def _lock(self, conn: Any, req: AdapterRequest) -> dict:
        self._reject_if_federated(req)
        before = self._read_status(conn, req)
        self._call(conn, "dba.lock_account", (req.account,), req)
        after = self._read_status(conn, req)
        return {
            "before": before,
            "after": after,
            # Named explicitly: an auditor may not accept this as a lock.
            "message": (
                f"{req.account} blocked from new connections on {req.target_id} "
                f"(CONNECTION LIMIT 0). Redshift has no account-lock primitive, "
                f"and existing sessions are not terminated."
            ),
            "detail": {"mechanism": "connection_limit_0"},
        }

    def _unlock(self, conn: Any, req: AdapterRequest) -> dict:
        self._reject_if_federated(req)
        before = self._read_status(conn, req)
        self._call(conn, "dba.unlock_account", (req.account,), req)
        return {
            "before": before,
            "after": self._read_status(conn, req),
            "message": f"{req.account} can connect again on {req.target_id}.",
            "detail": {"mechanism": "connection_limit_unlimited"},
        }

    def _grant_role(self, conn: Any, req: AdapterRequest) -> dict:
        self._reject_if_federated(req)
        role = req.require_role()
        self._call(conn, "dba.grant_role", (req.account, role), req)
        return {
            "before": "role not held",
            "after": role,
            "message": f"Granted {role} to {req.account}.",
        }

    def _revoke_role(self, conn: Any, req: AdapterRequest) -> dict:
        self._reject_if_federated(req)
        role = req.require_role()
        self._call(conn, "dba.revoke_role", (req.account, role), req)
        return {
            "before": role,
            "after": "role not held",
            "message": f"Revoked {role} from {req.account}.",
        }

    def _reset_password(self, conn: Any, req: AdapterRequest) -> dict:
        self._reject_if_federated(req)
        self._call(
            conn,
            "dba.reset_password",
            (req.account, req.require_password()),
            req,
        )
        return {
            "before": "previous password",
            "after": "temporary password set",
            # Said plainly, because the honest version is the useful one.
            "message": (
                "Password reset. Redshift cannot force a change at next login and "
                "has no password expiry, so this temporary password stays valid "
                "until the user changes it. Follow up with the user."
            ),
            "detail": {"must_change_supported": False, "expiry_supported": False},
        }

    def _status(self, conn: Any, req: AdapterRequest) -> dict:
        status = self._read_status(conn, req)
        return {
            "before": status,
            "after": status,
            "message": f"account is {status}",
            "detail": {"mechanism": "connection_limit"},
        }

    # ----------------------------------------------------------------- plumbing
    def _reject_if_federated(self, req: AdapterRequest) -> None:
        """Refuse loudly rather than appearing to act on a federated identity."""
        if _FEDERATED_PREFIX.match(req.account):
            raise PortalRefusal(
                f"{req.account} authenticates through federation, so there is no "
                f"local Redshift account to change. Handle this in Entra ID or IAM.",
                before="not applicable",
            )

    def _call(
        self, conn: Any, proc: str, args: tuple, req: AdapterRequest
    ) -> None:
        placeholders = ", ".join(["%s"] * len(args))
        sql = f"CALL {proc}({placeholders})"
        try:
            with conn.cursor() as cur:
                cur.execute(sql, args)
            conn.commit()
        except Exception as exc:  # noqa: BLE001
            try:
                conn.rollback()
            except Exception:  # noqa: BLE001
                pass
            raise_mapped(str(exc), before=None, target_id=req.target_id)
            raise  # pragma: no cover

    def _read_status(self, conn: Any, req: AdapterRequest) -> str:
        """Read state directly.

        The procedures use RAISE INFO for output, which the driver does not
        return as a row, so state is read from the catalogue instead. A missing
        row means the account is not a local user — refused, not assumed absent.
        """
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT COALESCE(useconnlimit, -1) AS connlimit
                      FROM pg_user_info
                     WHERE usename = %s
                    """,
                    (req.account,),
                )
                row = cur.fetchone()
        except Exception as exc:  # noqa: BLE001
            raise_mapped(str(exc), target_id=req.target_id)
            raise  # pragma: no cover

        if row is None:
            raise PortalRefusal(
                f"{req.account} does not exist as a local Redshift user on "
                f"{req.target_id}. If it authenticates through federation there is "
                f"nothing here to lock.",
                before="not applicable",
            )

        return "locked" if int(row[0]) == 0 else "unlocked"


_adapter = RedshiftAdapter()


def lambda_handler(event: dict, context: Any = None) -> dict:
    return _adapter.handle(event, context)
