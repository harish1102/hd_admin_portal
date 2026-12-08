"""Catalogue validator — a build gate, not a linter.

Run by the pipeline on every branch push:

    uv run python -m packages.catalogue_data.validate

A non-zero exit fails the build. That is the point: the role catalogue is the
only control over what the helpdesk can ever grant, and with no approval gate on
production grants (portal-plan.md R2) nothing else stands between a pull request
and a production privilege.

Any change to this directory also requires a DBA reviewer, enforced by branch
policy. Two independent controls, neither relying on someone remembering.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any

import yaml

HERE = Path(__file__).parent
ROLES_FILE = HERE / "roles.yaml"
TARGETS_FILE = HERE / "targets.yaml"

# Hard-coded, not configurable. A privileged role must never be grantable
# through a helpdesk portal, whatever a future catalogue entry claims.
FORBIDDEN_ROLE_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in (
        r"^dba$",
        r"^pdb_dba$",
        r"^sysdba$",
        r"^sysoper$",
        r"^sysadmin$",
        r"^securityadmin$",
        r"^serveradmin$",
        r"^setupadmin$",
        r"^processadmin$",
        r"^diskadmin$",
        r"^bulkadmin$",
        r"^db_owner$",
        r"^db_accessadmin$",
        r"^db_securityadmin$",
        r"^db_ddladmin$",
        r"^db_datawriter$",
        r"^rds_superuser$",
        r"^rds_replication$",
        r"^superuser$",
        r"^sys:superuser$",
        r"^sys:dba$",
        r"^public$",
        r"\bgrant\s+option\b",
        r"\badmin\s+option\b",
        r"^role_admin$",
        r"^connection_admin$",
        r"^system_user$",
        r"^imp_full_database$",
        r"^exp_full_database$",
        r"^select_catalog_role$",
    )
]

# A read-only role should not be named as though it writes. Catches the case
# where someone maps a business name to the wrong database role.
WRITE_SOUNDING = re.compile(
    r"(write|_rw\b|^rw_|insert|update|delete|ddl|admin|owner|all)", re.IGNORECASE
)

ENVIRONMENTS = {"dev", "test", "prod"}
PLATFORMS = {
    "oracle",
    "mssql",
    "aurora-postgresql",
    "aurora-mysql",
    "redshift",
    "azure-sql-mi",
}

errors: list[str] = []
warnings: list[str] = []


def fail(message: str) -> None:
    errors.append(message)


def warn(message: str) -> None:
    warnings.append(message)


def load(path: Path) -> dict[str, Any]:
    if not path.exists():
        fail(f"{path.name} is missing")
        return {}
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        fail(f"{path.name} is not valid YAML: {exc}")
        return {}


def validate_targets(data: dict[str, Any]) -> dict[str, dict]:
    targets: dict[str, dict] = {}
    entries = data.get("targets") or []
    if not entries:
        fail("targets.yaml defines no targets")
        return targets

    for entry in entries:
        tid = entry.get("target_id")
        if not tid:
            fail("a target entry has no target_id")
            continue
        if tid in targets:
            fail(f"duplicate target_id: {tid}")
            continue
        if entry.get("platform") not in PLATFORMS:
            fail(f"{tid}: unknown platform {entry.get('platform')!r}")
        if entry.get("environment") not in ENVIRONMENTS:
            fail(f"{tid}: unknown environment {entry.get('environment')!r}")
        if not entry.get("owner_team"):
            fail(f"{tid}: owner_team is required — someone must be accountable")
        if not entry.get("managed", True) and not entry.get("unmanaged_reason"):
            fail(
                f"{tid}: managed=false requires unmanaged_reason, so the UI can "
                f"explain itself instead of showing an empty result"
            )
        targets[tid] = entry
    return targets


def validate_roles(data: dict[str, Any], targets: dict[str, dict]) -> None:
    entries = data.get("roles") or []
    if not entries:
        fail("roles.yaml defines no roles")
        return

    seen: set[str] = set()

    for role in entries:
        name = role.get("name")
        if not name:
            fail("a role entry has no name")
            continue
        if name in seen:
            fail(f"duplicate catalogue role name: {name}")
            continue
        seen.add(name)

        if not role.get("description"):
            fail(f"{name}: description is required — helpdesk must understand it")
        if not role.get("owner_team"):
            fail(f"{name}: owner_team is required")

        # -------------------------------------------------- read-only rule
        if role.get("read_only") is not True:
            fail(
                f"{name}: read_only must be true. Write access is not grantable "
                f"through this portal."
            )

        ttl = role.get("ttl_hours")
        if ttl is not None and (not isinstance(ttl, int) or ttl < 1):
            fail(f"{name}: ttl_hours must be a positive integer if present")

        mappings = role.get("targets") or []
        if not mappings:
            fail(f"{name}: has no target mappings, so it can never be granted")

        for mapping in mappings:
            tid = mapping.get("target_id")
            db_role = mapping.get("db_role")

            if not tid or not db_role:
                fail(f"{name}: a mapping is missing target_id or db_role")
                continue

            if tid not in targets:
                fail(f"{name}: mapping references unknown target {tid}")
                continue

            target = targets[tid]

            if not target.get("managed", True):
                fail(
                    f"{name}: maps to {tid}, which is not managed by the portal. "
                    f"A grant there can never be executed."
                )

            # ------------------------------------ privileged role deny-list
            for pattern in FORBIDDEN_ROLE_PATTERNS:
                if pattern.search(db_role.strip()):
                    fail(
                        f"{name} -> {tid}: db_role {db_role!r} is a privileged "
                        f"role and must never be grantable by the helpdesk"
                    )
                    break

            # --------------------------- production must be read-only (R2)
            if target.get("environment") == "prod" and WRITE_SOUNDING.search(db_role):
                fail(
                    f"{name} -> {tid}: {db_role!r} looks like a write or admin "
                    f"role on a PRODUCTION target. Production entries must be "
                    f"read-only (portal-plan.md R2). If this is genuinely needed, "
                    f"reintroduce the approval gate first."
                )

            # TTL is a primary control in the absence of approvals, so flag a
            # prod grant that never expires.
            if target.get("environment") == "prod" and ttl is None:
                warn(
                    f"{name} -> {tid}: production grant with no ttl_hours. "
                    f"Auto-expiry is a primary control here."
                )

    # Every managed target should offer something, or helpdesk hits a dead end.
    mapped = {
        m.get("target_id")
        for role in entries
        for m in (role.get("targets") or [])
    }
    for tid, target in targets.items():
        if target.get("managed", True) and tid not in mapped:
            warn(f"{tid} is managed but has no catalogue roles mapped to it")


def main() -> int:
    targets = validate_targets(load(TARGETS_FILE))
    validate_roles(load(ROLES_FILE), targets)

    for message in warnings:
        print(f"WARN  {message}")

    if errors:
        print()
        for message in errors:
            print(f"FAIL  {message}")
        print(f"\ncatalogue validation failed: {len(errors)} error(s)")
        return 1

    role_count = len((load(ROLES_FILE).get("roles") or []))
    print(
        f"catalogue OK — {role_count} role(s), {len(targets)} target(s), "
        f"{len(warnings)} warning(s)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
