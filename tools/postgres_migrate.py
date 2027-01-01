#!/usr/bin/env python3
"""Apply the runtime PostgreSQL schema and migrate SQLite data into it.

Usage (DATABASE_URL comes from the host secret manager, never argv):
  DATABASE_URL=postgres://... python3 tools/postgres_migrate.py apply-schema
  DATABASE_URL=postgres://... python3 tools/postgres_migrate.py migrate \
      --source /data/agentra.db [--dry-run]
  DATABASE_URL=postgres://... python3 tools/postgres_migrate.py verify \
      --source /data/agentra.db

Migration preserves ids, copies only columns present on both sides,
resets identity sequences, and refuses to write into a non-empty target
unless --allow-nonempty is given. Verification compares per-table row
counts and SHA-256 checksums of canonical row dumps, and checks known
foreign-key relations for orphans. Nothing here has been executed against
a live PostgreSQL in this repository; rehearse on staging first.
"""
import argparse
import hashlib
import json
import os
import re
import sqlite3
import sys

APP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, APP)
from database import connect_postgres, validate_database_url  # noqa: E402

SCHEMA_FILE = os.path.join(APP, "db", "postgres", "003_runtime_schema.sql")

# Copy order respects the application's logical relations.
TABLE_ORDER = [
    "tenants", "users", "branches", "resources", "services", "prices",
    "agents", "kb_sources", "kb_chunks", "customers", "conversations",
    "messages", "opportunities", "tickets", "followups", "quotes",
    "approvals", "bookings", "orders", "order_items", "invoices",
    "campaigns", "campaign_recipients", "subscriptions", "usage_events",
    "recommendations", "wa_contacts", "wa_events", "payment_attempts",
    "payment_events", "sessions", "password_reset_tokens",
    "mfa_challenges", "mfa_recovery_codes", "audit_log",
]

# (child_table, child_column, parent_table) orphan checks.
RELATIONS = [
    ("users", "tenant_id", "tenants"), ("branches", "tenant_id", "tenants"),
    ("resources", "branch_id", "branches"), ("services", "branch_id", "branches"),
    ("prices", "service_id", "services"), ("kb_chunks", "source_id", "kb_sources"),
    ("conversations", "customer_id", "customers"),
    ("messages", "conversation_id", "conversations"),
    ("quotes", "conversation_id", "conversations"),
    ("quotes", "service_id", "services"), ("approvals", "quote_id", "quotes"),
    ("bookings", "quote_id", "quotes"), ("bookings", "customer_id", "customers"),
    ("bookings", "resource_id", "resources"),
    ("order_items", "order_id", "orders"), ("invoices", "order_id", "orders"),
    ("campaign_recipients", "campaign_id", "campaigns"),
    ("sessions", "user_id", "users"),
]

_IDENT = re.compile(r"^[a-z_]+$")


def _ident(name):
    if not _IDENT.fullmatch(name):
        raise ValueError(f"unsafe identifier: {name!r}")
    return name


def sqlite_tables(conn):
    return [r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]


def sqlite_columns(conn, table):
    sql = "PRAGMA table_info(" + _ident(table) + ")"  # allowlisted identifier only
    return [r[1] for r in conn.execute(sql)]


def postgres_columns(conn, table):
    rows = conn.execute(
        "SELECT column_name FROM information_schema.columns "
        "WHERE table_schema='public' AND table_name=? ORDER BY ordinal_position",
        (table,)).fetchall()
    return [r[0] for r in rows]


def apply_schema(conn, schema_path=SCHEMA_FILE):
    with open(schema_path, encoding="utf-8") as fh:
        script = fh.read()
    conn.executescript(script)
    conn.commit()
    return {"applied": os.path.basename(schema_path)}


def _canonical_rows(rows):
    return json.dumps(rows, ensure_ascii=False, sort_keys=True, default=str)


def table_checksum(rows):
    return hashlib.sha256(_canonical_rows(rows).encode("utf-8")).hexdigest()


def read_sqlite_table(conn, table, columns):
    cols = ", ".join(_ident(c) for c in columns)
    order = "id" if "id" in columns else columns[0]
    return [list(r) for r in conn.execute(
        f"SELECT {cols} FROM {_ident(table)} ORDER BY {_ident(order)}")]


def read_postgres_table(conn, table, columns):
    cols = ", ".join(_ident(c) for c in columns)
    order = "id" if "id" in columns else columns[0]
    return [list(r) for r in conn.execute(
        f"SELECT {cols} FROM {_ident(table)} ORDER BY {_ident(order)}").fetchall()]


def migrate(source_path, target, dry_run=False, allow_nonempty=False):
    """Copy SQLite -> PostgreSQL. ``target`` is a database.PostgresConnection
    (or a compatible fake in tests). Returns a per-table report."""
    src = sqlite3.connect(f"file:{source_path}?mode=ro", uri=True)
    try:
        available = set(sqlite_tables(src))
        report = {}
        for table in TABLE_ORDER:
            if table not in available:
                continue
            target_cols = postgres_columns(target, table)
            if not target_cols:
                raise RuntimeError(f"target table missing: {table} (run apply-schema first)")
            columns = [c for c in sqlite_columns(src, table) if c in target_cols]
            rows = read_sqlite_table(src, table, columns)
            existing = target.execute(
                f"SELECT COUNT(*) FROM {_ident(table)}").fetchone()[0]
            if existing and not allow_nonempty and not dry_run:
                raise RuntimeError(
                    f"target table {table} already has {existing} rows; "
                    "refusing to merge (use a fresh database or --allow-nonempty)")
            report[table] = {"rows": len(rows), "columns": columns,
                             "checksum": table_checksum(rows)}
            if dry_run or not rows:
                continue
            placeholders = ",".join("?" * len(columns))
            target.executemany(
                f"INSERT INTO {_ident(table)}({', '.join(columns)}) VALUES({placeholders})",
                rows)
        if not dry_run:
            for table in TABLE_ORDER:
                if table in report and "id" in report[table]["columns"]:
                    target.execute(
                        "SELECT setval(pg_get_serial_sequence(?, 'id'), "
                        f"COALESCE((SELECT MAX(id) FROM {_ident(table)}), 1))", (table,))
            target.commit()
        return report
    except Exception:
        if not dry_run:
            target.rollback()
        raise
    finally:
        src.close()


def verify(source_path, target):
    """Compare counts/checksums and check orphan relations on the target."""
    src = sqlite3.connect(f"file:{source_path}?mode=ro", uri=True)
    try:
        available = set(sqlite_tables(src))
        tables = {}
        ok = True
        for table in TABLE_ORDER:
            if table not in available:
                continue
            target_cols = postgres_columns(target, table)
            columns = [c for c in sqlite_columns(src, table) if c in target_cols]
            source_rows = read_sqlite_table(src, table, columns)
            target_rows = read_postgres_table(target, table, columns)
            match = (len(source_rows) == len(target_rows)
                     and table_checksum(source_rows) == table_checksum(target_rows))
            ok = ok and match
            tables[table] = {"source_rows": len(source_rows),
                             "target_rows": len(target_rows), "match": match}
        orphans = {}
        for child, column, parent in RELATIONS:
            if child not in available:
                continue
            count = target.execute(
                f"SELECT COUNT(*) FROM {_ident(child)} c LEFT JOIN {_ident(parent)} p "
                f"ON p.id = c.{_ident(column)} "
                f"WHERE c.{_ident(column)} IS NOT NULL AND p.id IS NULL").fetchone()[0]
            if count:
                orphans[f"{child}.{column}->{parent}"] = count
                ok = False
        return {"ok": ok, "tables": tables, "orphans": orphans}
    finally:
        src.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["apply-schema", "migrate", "verify"])
    parser.add_argument("--source", default=os.environ.get("AGENTRA_DB", os.path.join(APP, "agentra.db")))
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--allow-nonempty", action="store_true")
    args = parser.parse_args(argv)
    url = validate_database_url(os.environ.get("DATABASE_URL", ""))
    if not url:
        print("DATABASE_URL is not set; refusing to guess a target", file=sys.stderr)
        return 2
    conn = connect_postgres(url)
    try:
        if args.command == "apply-schema":
            result = apply_schema(conn)
        elif args.command == "migrate":
            result = migrate(args.source, conn, dry_run=args.dry_run,
                             allow_nonempty=args.allow_nonempty)
        else:
            result = verify(args.source, conn)
        print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
        return 0 if result.get("ok", True) else 1
    finally:
        conn.close()


if __name__ == "__main__":
    sys.exit(main())
