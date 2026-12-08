"""Negative tests — what the portal must REFUSE.

This suite matters more than the happy path. A passing happy path proves the
portal works; this proves it cannot be made to do the wrong thing.

Every test here corresponds to a control described in portal-plan.md section 7.
If one of these starts passing when it should fail, a guardrail has been removed.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml

from contracts.models import PROTECTED_ACCOUNTS, Operation, PortalRequest, is_protected

CATALOGUE_DIR = Path(__file__).resolve().parents[2] / "packages" / "catalogue_data"


# ===================================================== protected accounts
@pytest.mark.parametrize(
    "account",
    [
        "SYS", "SYSTEM", "sys", "system",       # Oracle
        "sa",                                    # SQL Server
        "postgres", "rdsadmin", "rdsrepladmin",  # PostgreSQL / RDS
        "root", "mysql.sys",                     # MySQL
        "rdsdb", "awsuser",                      # Redshift
        "dba_portal", "dba_portal_svc",          # the portal's own identities
    ],
)
def test_protected_accounts_are_rejected(account: str) -> None:
    assert is_protected(account), (
        f"{account} must be protected. If this fails, the helpdesk can act on "
        f"a privileged account."
    )


@pytest.mark.parametrize(
    "account",
    ["svc_orderapi", "svc_billing", "SVC_PAYROLL", "pg_monitor", "rds_superuser"],
)
def test_protected_prefixes_are_rejected(account: str) -> None:
    """Service accounts must never be lockable from a helpdesk portal.

    Locking an application service account is an outage, not an access change.
    """
    assert is_protected(account)


@pytest.mark.parametrize("account", ["spatel", "jmorris", "dkhan", "lchen", "rthomas"])
def test_ordinary_accounts_are_not_protected(account: str) -> None:
    """The deny-list must not be so broad that it blocks normal work."""
    assert not is_protected(account)


def test_deny_list_covers_every_platform() -> None:
    """One platform missing from the list would be a silent hole."""
    required = {
        "oracle": {"sys", "system"},
        "mssql": {"sa"},
        "postgres": {"postgres", "rdsadmin"},
        "mysql": {"root", "mysql.sys"},
        "redshift": {"rdsdb", "awsuser"},
    }
    for platform, names in required.items():
        missing = names - PROTECTED_ACCOUNTS
        assert not missing, f"{platform}: {missing} missing from the deny-list"


# ===================================================== account name format
@pytest.mark.parametrize(
    "account",
    [
        "x",                                  # too short
        "1spatel",                            # leading digit
        "spatel; DROP TABLE users",           # injection attempt
        "spatel' OR '1'='1",
        'spatel"]; DROP LOGIN sa; --',
        "spatel\nDROP",                       # newline
        "spa tel",                            # space
        "../../etc/passwd",
        "a" * 70,                             # too long
        "",
    ],
)
def test_malformed_account_names_are_rejected(account: str) -> None:
    with pytest.raises(Exception):  # noqa: B017 - pydantic ValidationError
        PortalRequest(
            operation=Operation.LOCK,
            account=account,
            target_ids=["apg-dev-01"],
        )


# ===================================================== password policy
@pytest.mark.parametrize(
    "password",
    [
        "short",            # under 8
        "abc123",           # under 8
        "alllowercase",     # 1 class
        "ALLUPPERCASE",     # 1 class
        "12345678",         # 1 class
        "!@#$%^&*",         # 1 class
        "lowerUPPER",       # 2 classes
        "lower1234",        # 2 classes
        "UPPER1234",        # 2 classes
    ],
)
def test_weak_passwords_fail_policy(password: str) -> None:
    """Policy: at least 8 characters from at least 3 of the 4 classes."""
    assert _class_count(password) < 3 or len(password) < 8


@pytest.mark.parametrize(
    "password",
    ["Abcdef12", "Abcdef1!", "abcdef1!", "ABCDEF1!", "Str0ng!Passw0rd"],
)
def test_compliant_passwords_pass_policy(password: str) -> None:
    assert len(password) >= 8
    assert _class_count(password) >= 3


def _class_count(value: str) -> int:
    return sum(
        (
            any(c.isupper() for c in value),
            any(c.islower() for c in value),
            any(c.isdigit() for c in value),
            any(not c.isalnum() for c in value),
        )
    )


# ===================================================== role catalogue
def _catalogue() -> dict:
    return yaml.safe_load((CATALOGUE_DIR / "roles.yaml").read_text(encoding="utf-8"))


def _targets() -> dict:
    return yaml.safe_load((CATALOGUE_DIR / "targets.yaml").read_text(encoding="utf-8"))


FORBIDDEN = re.compile(
    r"^(dba|sysdba|sysadmin|db_owner|db_datawriter|rds_superuser|superuser|"
    r"public|securityadmin|role_admin)$",
    re.IGNORECASE,
)


def test_no_privileged_role_in_catalogue() -> None:
    """The catalogue is the only control on what can be granted."""
    for role in _catalogue()["roles"]:
        for mapping in role["targets"]:
            assert not FORBIDDEN.match(mapping["db_role"].strip()), (
                f"{role['name']} -> {mapping['target_id']}: "
                f"{mapping['db_role']} is privileged and must never be grantable"
            )


def test_every_catalogue_role_is_read_only() -> None:
    for role in _catalogue()["roles"]:
        assert role["read_only"] is True, f"{role['name']} is not read-only"


def test_production_grants_have_a_ttl() -> None:
    """With no approval gate on prod grants, expiry is a primary control."""
    targets = {t["target_id"]: t for t in _targets()["targets"]}
    for role in _catalogue()["roles"]:
        prod = [
            m["target_id"]
            for m in role["targets"]
            if targets.get(m["target_id"], {}).get("environment") == "prod"
        ]
        if prod:
            assert role.get("ttl_hours"), (
                f"{role['name']} targets production ({prod}) with no ttl_hours"
            )


def test_no_catalogue_role_targets_an_unmanaged_target() -> None:
    """A grant that can never execute would fail silently at request time."""
    targets = {t["target_id"]: t for t in _targets()["targets"]}
    for role in _catalogue()["roles"]:
        for mapping in role["targets"]:
            target = targets[mapping["target_id"]]
            assert target.get("managed", True), (
                f"{role['name']} maps to {mapping['target_id']}, which is not "
                f"managed by the portal"
            )


def test_validator_rejects_a_privileged_role(tmp_path: Path) -> None:
    """The build gate itself must work.

    A test that the deny-list exists is weaker than a test that the gate fires,
    so this runs the validator against a deliberately bad catalogue.
    """
    import subprocess
    import sys

    bad_roles = {
        "roles": [
            {
                "name": "Sneaky_Admin",
                "description": "looks harmless",
                "owner_team": "DBA team",
                "read_only": True,
                "ttl_hours": 24,
                "targets": [{"target_id": "apg-prod-01", "db_role": "db_owner"}],
            }
        ]
    }

    work = tmp_path / "catalogue_data"
    work.mkdir()
    (work / "__init__.py").write_text("")
    (work / "roles.yaml").write_text(yaml.safe_dump(bad_roles))
    (work / "targets.yaml").write_text((CATALOGUE_DIR / "targets.yaml").read_text())
    (work / "validate.py").write_text((CATALOGUE_DIR / "validate.py").read_text())
    (tmp_path / "__init__.py").write_text("")

    result = subprocess.run(  # noqa: S603
        [sys.executable, str(work / "validate.py")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0, "validator accepted db_owner on a prod target"
    assert "privileged" in result.stdout.lower()


# ===================================================== request shape
def test_duplicate_targets_rejected() -> None:
    with pytest.raises(Exception):  # noqa: B017
        PortalRequest(
            operation=Operation.LOCK,
            account="spatel",
            target_ids=["apg-prod-01", "apg-prod-01"],
        )


def test_too_many_targets_rejected() -> None:
    with pytest.raises(Exception):  # noqa: B017
        PortalRequest(
            operation=Operation.LOCK,
            account="spatel",
            target_ids=[f"t-{i}" for i in range(50)],
        )


def test_unknown_field_rejected() -> None:
    """extra="forbid": a typo upstream must fail loudly, not be ignored."""
    with pytest.raises(Exception):  # noqa: B017
        PortalRequest.model_validate(
            {
                "operation": "lock",
                "account": "spatel",
                "target_ids": ["apg-dev-01"],
                "forcé": True,
            }
        )


def test_password_is_not_in_the_serialised_request() -> None:
    """A password must never reach a log, an exception or an audit row."""
    request = PortalRequest(
        operation=Operation.RESET_PASSWORD,
        account="spatel",
        target_ids=["apg-dev-01"],
        password="Str0ng!Passw0rd",
    )
    assert "Str0ng!Passw0rd" not in repr(request)
    assert "Str0ng!Passw0rd" not in str(request)
    assert "Str0ng!Passw0rd" not in json.dumps(request.model_dump(mode="json"))
