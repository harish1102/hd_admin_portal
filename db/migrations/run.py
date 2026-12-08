"""Database migration runner.

One Python runner for all five platforms, using the same drivers as the
adapters. That removes psql, sqlcmd, the MySQL client, SQLcl and the JDK from
the build agent, and gives one consistent error handling and exit code instead
of five sets of client-specific flags.

Runs on the build agent, which is inside the VPC. A Microsoft-hosted agent
cannot reach private Aurora at all.

    uv run python -m db.migrations.run --env dev
    uv run python -m db.migrations.run --env dev --target apg-dev-01 --dry-run

Properties:
  * Versioned. Files are applied in filename order.
  * Idempotent. Applied versions are recorded in dba_portal_schema_history.
  * Checksummed. An already-applied file that has since been edited aborts the
    run rather than silently diverging from what is deployed.
  * Forward-only. There is no down migration: a half-reverted privilege
    boundary is more dangerous than an old one.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

MIGRATIONS_DIR = Path(__file__).parent / "versions"
HISTORY_TABLE = "dba_portal_schema_history"

# Oracle and SQL Server need statement splitting; the others accept a script.
STATEMENT_SPLIT = {
    "oracle": re.compile(r"^/\s*$", re.MULTILINE),
    "mssql": re.compile(r"^\s*GO\s*$", re.MULTILINE | re.IGNORECASE),
}


@dataclass(frozen=True)
class Migration:
    version: str
    platform: str
    name: str
    path: Path

    @property
    def checksum(self) -> str:
        return hashlib.sha256(self.path.read_bytes()).hexdigest()[:32]


def discover(platform: str | None) -> list[Migration]:
    """Collect migrations from versions/<platform>/NNN__name.sql."""
    found: list[Migration] = []
    if not MIGRATIONS_DIR.exists():
        return found

    for platform_dir in sorted(MIGRATIONS_DIR.iterdir()):
        if not platform_dir.is_dir():
            continue
        if platform and platform_dir.name != platform:
            continue
        for path in sorted(platform_dir.glob("*.sql")):
            match = re.match(r"^(\d+)__(.+)\.sql$", path.name)
            if not match:
                print(f"SKIP  {path.name}: does not match NNN__name.sql")
                continue
            found.append(
                Migration(
                    version=match.group(1),
                    platform=platform_dir.name,
                    name=match.group(2),
                    path=path,
                )
            )
    return found


# --------------------------------------------------------------- connections
def connect(platform: str, cfg: dict):
    """Open an admin connection. Credentials come from the environment.

    The runner connects with DBA-level credentials because it creates the very
    procedures that the portal's service account is later restricted to. Those
    credentials exist only on the build agent, never in a Lambda.
    """
    if platform == "oracle":
        import oracledb

        return oracledb.connect(
            user=os.environ["ORACLE_ADMIN_USER"],
            password=os.environ["ORACLE_ADMIN_PASSWORD"],
            dsn=oracledb.makedsn(
                cfg["host"], cfg["port"], service_name=cfg["service_name"]
            ),
        )

    if platform == "mssql":
        import pymssql

        return pymssql.connect(
            server=cfg["host"],
            port=cfg["port"],
            user=os.environ["MSSQL_ADMIN_USER"],
            password=os.environ["MSSQL_ADMIN_PASSWORD"],
            database=cfg["db_name"],
            autocommit=True,  # DDL batches; no useful transaction boundary
        )

    if platform == "aurora-postgresql":
        import psycopg

        return psycopg.connect(
            host=cfg["host"],
            port=cfg["port"],
            user=os.environ["PG_ADMIN_USER"],
            password=os.environ["PG_ADMIN_PASSWORD"],
            dbname=cfg["db_name"],
            sslmode="verify-full",
            sslrootcert=os.environ.get("PG_SSLROOTCERT", "/etc/ssl/certs/rds-ca.pem"),
            autocommit=True,
        )

    if platform == "aurora-mysql":
        import pymysql

        return pymysql.connect(
            host=cfg["host"],
            port=cfg["port"],
            user=os.environ["MYSQL_ADMIN_USER"],
            password=os.environ["MYSQL_ADMIN_PASSWORD"],
            database=cfg["db_name"],
            ssl={"ca": os.environ.get("MYSQL_SSLROOTCERT", "/etc/ssl/certs/rds-ca.pem")},
            autocommit=True,
        )

    if platform == "redshift":
        import redshift_connector

        return redshift_connector.connect(
            host=cfg["host"],
            port=cfg["port"],
            database=cfg["db_name"],
            user=os.environ["REDSHIFT_ADMIN_USER"],
            password=os.environ["REDSHIFT_ADMIN_PASSWORD"],
            ssl=True,
        )

    raise SystemExit(f"unknown platform: {platform}")


# --------------------------------------------------------------- history
HISTORY_DDL = {
    "oracle": f"""
        DECLARE v NUMBER;
        BEGIN
          SELECT COUNT(*) INTO v FROM all_tables
           WHERE table_name = UPPER('{HISTORY_TABLE}');
          IF v = 0 THEN
            EXECUTE IMMEDIATE 'CREATE TABLE {HISTORY_TABLE} (
              version VARCHAR2(20) PRIMARY KEY,
              name VARCHAR2(200),
              checksum VARCHAR2(64),
              applied_at TIMESTAMP,
              applied_by VARCHAR2(100))';
          END IF;
        END;
    """,
    "default": f"""
        CREATE TABLE IF NOT EXISTS {HISTORY_TABLE} (
          version    VARCHAR(20) PRIMARY KEY,
          name       VARCHAR(200),
          checksum   VARCHAR(64),
          applied_at TIMESTAMP,
          applied_by VARCHAR(100)
        )
    """,
    "mssql": f"""
        IF OBJECT_ID('{HISTORY_TABLE}') IS NULL
          CREATE TABLE {HISTORY_TABLE} (
            version    VARCHAR(20) PRIMARY KEY,
            name       VARCHAR(200),
            checksum   VARCHAR(64),
            applied_at DATETIME2,
            applied_by VARCHAR(100)
          )
    """,
}


def ensure_history(conn, platform: str) -> None:
    ddl = HISTORY_DDL.get(platform, HISTORY_DDL["default"])
    cur = conn.cursor()
    cur.execute(ddl)
    _commit(conn)


def applied_versions(conn, platform: str) -> dict[str, str]:
    cur = conn.cursor()
    cur.execute(f"SELECT version, checksum FROM {HISTORY_TABLE}")  # noqa: S608
    return {str(row[0]): str(row[1]) for row in cur.fetchall()}


def record(conn, platform: str, migration: Migration) -> None:
    cur = conn.cursor()
    placeholder = ":1" if platform == "oracle" else "%s"
    values = ", ".join(
        f":{i + 1}" if platform == "oracle" else "%s" for i in range(5)
    )
    cur.execute(
        f"INSERT INTO {HISTORY_TABLE} "  # noqa: S608
        f"(version, name, checksum, applied_at, applied_by) VALUES ({values})",
        (
            migration.version,
            migration.name,
            migration.checksum,
            datetime.now(timezone.utc),
            os.environ.get("BUILD_REQUESTEDFOR", "pipeline"),
        ),
    )
    _commit(conn)
    del placeholder


def _commit(conn) -> None:
    try:
        conn.commit()
    except Exception:  # noqa: BLE001 - autocommit connections raise here
        pass


# --------------------------------------------------------------- execution
def apply(conn, platform: str, migration: Migration, dry_run: bool) -> None:
    sql = migration.path.read_text(encoding="utf-8")

    splitter = STATEMENT_SPLIT.get(platform)
    statements = (
        [s.strip() for s in splitter.split(sql) if s.strip()] if splitter else [sql]
    )

    print(f"APPLY {migration.platform}/{migration.version} {migration.name} "
          f"({len(statements)} statement(s)){' [dry-run]' if dry_run else ''}")
    if dry_run:
        return

    cur = conn.cursor()
    for index, statement in enumerate(statements, start=1):
        try:
            cur.execute(statement)
        except Exception as exc:  # noqa: BLE001
            # Fail loudly with the statement index. A migration that half-applied
            # must be visible, not swallowed.
            print(
                f"FAIL  {migration.platform}/{migration.version} "
                f"statement {index}: {exc}"
            )
            raise
    _commit(conn)


def main() -> int:
    parser = argparse.ArgumentParser(description="Apply database migrations")
    parser.add_argument("--env", required=True, choices=["dev", "test", "prod"])
    parser.add_argument("--platform", help="limit to one platform")
    parser.add_argument("--target", help="limit to one target_id")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    import json

    config_path = Path(__file__).parent / "targets.json"
    if not config_path.exists():
        print(f"missing {config_path}; generated by the pipeline from cdk.json")
        return 2
    config = json.loads(config_path.read_text())[args.env]

    migrations = discover(args.platform)
    if not migrations:
        print("no migrations found")
        return 0

    exit_code = 0

    for platform, cfg in config.items():
        if args.platform and platform != args.platform:
            continue
        if args.target and cfg.get("target_id") != args.target:
            continue

        pending = [m for m in migrations if m.platform == platform]
        if not pending:
            continue

        print(f"\n=== {platform} / {args.env} ({cfg['host']}) ===")
        try:
            conn = connect(platform, cfg)
        except Exception as exc:  # noqa: BLE001
            print(f"FAIL  cannot connect to {platform}: {type(exc).__name__}: {exc}")
            exit_code = 1
            continue

        try:
            ensure_history(conn, platform)
            already = applied_versions(conn, platform)

            for migration in pending:
                if migration.version in already:
                    if already[migration.version] != migration.checksum:
                        # An applied file has been edited. Continuing would
                        # leave the database out of step with the repository.
                        print(
                            f"FAIL  {platform}/{migration.version} was applied "
                            f"with a different checksum. Edit of an applied "
                            f"migration is not allowed - add a new version."
                        )
                        exit_code = 1
                        break
                    print(f"SKIP  {platform}/{migration.version} already applied")
                    continue

                apply(conn, platform, migration, args.dry_run)
                if not args.dry_run:
                    record(conn, platform, migration)
        except Exception:  # noqa: BLE001
            exit_code = 1
        finally:
            conn.close()

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
