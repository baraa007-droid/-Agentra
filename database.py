#!/usr/bin/env python3
"""Optional PostgreSQL data layer for Agentra.

SQLite remains the default. When ``DATABASE_URL`` is a postgres:// or
postgresql:// URL, psycopg is imported lazily and a small compatibility
wrapper translates the application's existing SQLite-flavoured SQL:

* ``?`` placeholders -> ``%s`` (outside string literals)
* ``INSERT OR IGNORE`` -> ``INSERT ... ON CONFLICT DO NOTHING``
* ``BEGIN IMMEDIATE`` -> transaction-scoped advisory lock (serialises the
  booking-conflict critical sections the way SQLite's write lock did)
* ``PRAGMA table_info(t)`` -> information_schema lookup returning ``name``
* ``cursor.lastrowid`` -> ``RETURNING id`` on inserts into id tables

The wrapper is deliberately narrow: it covers exactly the SQL shapes in
server.py. It is unit-tested with a fake psycopg module; running against a
live PostgreSQL still requires staging verification (see
docs/POSTGRES_MIGRATION.md).
"""
import re
import sqlite3

# Tables whose primary key is a surrogate ``id`` (sessions/password tokens
# use text keys and must not get RETURNING id).
ID_TABLES = {
    "tenants", "users", "branches", "resources", "services", "prices",
    "agents", "kb_sources", "customers", "conversations", "messages",
    "opportunities", "tickets", "followups", "quotes", "approvals",
    "bookings", "audit_log", "wa_events", "wa_contacts", "orders",
    "order_items", "invoices", "campaigns", "campaign_recipients",
    "subscriptions", "usage_events", "recommendations", "kb_chunks",
    "payment_attempts", "payment_events", "password_reset_tokens",
    "mfa_challenges", "mfa_recovery_codes",
}

ADVISORY_LOCK_KEY = 727_001  # arbitrary fixed key for booking critical sections


class DatabaseConfigError(RuntimeError):
    """Invalid database configuration; messages never include URL values."""


def is_postgres_url(url):
    return bool(url) and url.strip().lower().startswith(("postgres://", "postgresql://"))


def validate_database_url(url):
    """Return '' for SQLite default or the URL; raise on anything else."""
    url = (url or "").strip()
    if not url:
        return ""
    if is_postgres_url(url):
        return url
    raise DatabaseConfigError(
        "DATABASE_URL must be a postgres:// or postgresql:// URL when set "
        "(leave it unset to use SQLite)")


def _translate_placeholders(sql):
    """? -> %s and literal % -> %% outside single-quoted literals.

    psycopg uses %s placeholders, so literal percent signs (e.g. LIKE
    patterns) must be doubled; inside string literals psycopg still parses
    %s, so doubling applies there too, but ? inside literals stays literal.
    """
    out = []
    in_literal = False
    i = 0
    while i < len(sql):
        ch = sql[i]
        if in_literal:
            if ch == "'":
                if sql[i + 1:i + 2] == "'":  # escaped quote
                    out.append("''")
                    i += 2
                    continue
                in_literal = False
                out.append(ch)
            elif ch == "%":
                out.append("%%")
            else:
                out.append(ch)
        else:
            if ch == "'":
                in_literal = True
                out.append(ch)
            elif ch == "?":
                out.append("%s")
            elif ch == "%":
                out.append("%%")
            else:
                out.append(ch)
        i += 1
    return "".join(out)


_INSERT_RE = re.compile(
    r"^\s*INSERT\s+(OR\s+IGNORE\s+)?INTO\s+([a-z_]+)\s*\(", re.IGNORECASE)
_PRAGMA_TABLE_RE = re.compile(r"^\s*PRAGMA\s+table_info\(\s*([a-z_]+)\s*\)\s*;?\s*$", re.IGNORECASE)


def translate_sql(sql):
    """Translate one application SQL statement to PostgreSQL dialect.

    Returns (sql, wants_lastrowid)."""
    stripped = sql.strip()
    upper = stripped.upper()
    if upper.rstrip(";") == "BEGIN IMMEDIATE":
        return (f"SELECT pg_advisory_xact_lock({ADVISORY_LOCK_KEY})", False)
    if upper.startswith("PRAGMA FOREIGN_KEYS"):
        return ("SELECT 1", False)
    pragma = _PRAGMA_TABLE_RE.match(stripped)
    if pragma:
        table = pragma.group(1)
        return ("SELECT column_name AS name FROM information_schema.columns "
                f"WHERE table_schema='public' AND table_name='{table}' "
                "ORDER BY ordinal_position", False)
    wants_id = False
    match = _INSERT_RE.match(stripped)
    if match:
        ignore, table = match.group(1), match.group(2).lower()
        body = stripped
        if ignore:
            body = re.sub(r"INSERT\s+OR\s+IGNORE\s+INTO", "INSERT INTO", body, count=1, flags=re.I)
            body = body.rstrip().rstrip(";") + " ON CONFLICT DO NOTHING"
        if table in ID_TABLES and "RETURNING" not in upper:
            body = body.rstrip().rstrip(";") + " RETURNING id"
            wants_id = True
        return (_translate_placeholders(body), wants_id)
    return (_translate_placeholders(sql), False)


def postgres_schema(sqlite_schema):
    """Convert the application's SQLite DDL to equivalent PostgreSQL DDL.

    INTEGER PRIMARY KEY becomes an identity column that still accepts
    explicit ids during data migration (GENERATED BY DEFAULT)."""
    out = sqlite_schema
    out = re.sub(r"\bid INTEGER PRIMARY KEY\b",
                 "id bigint GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY", out)
    out = re.sub(r"\bINTEGER\b", "bigint", out)
    return out


class Row:
    """Dict-like row supporting row['col'], row[0], keys(), dict(row)."""

    __slots__ = ("_cols", "_vals")

    def __init__(self, cols, vals):
        self._cols = tuple(cols)
        self._vals = tuple(vals)

    def __getitem__(self, key):
        if isinstance(key, int):
            return self._vals[key]
        return self._vals[self._cols.index(key)]

    def keys(self):
        return list(self._cols)

    def __iter__(self):
        return iter(self._vals)

    def __len__(self):
        return len(self._vals)

    def __repr__(self):
        return f"Row({dict(zip(self._cols, self._vals))!r})"


class _Cursor:
    def __init__(self, cursor, lastrowid=None):
        self._cursor = cursor
        self.lastrowid = lastrowid
        self.rowcount = cursor.rowcount if cursor is not None else -1

    def _wrap(self, row):
        if row is None:
            return None
        cols = [d.name for d in self._cursor.description]
        return Row(cols, row)

    def fetchone(self):
        return self._wrap(self._cursor.fetchone())

    def fetchall(self):
        return [self._wrap(r) for r in self._cursor.fetchall()]

    def __iter__(self):
        while True:
            row = self._cursor.fetchone()
            if row is None:
                return
            yield self._wrap(row)


class PostgresConnection:
    """sqlite3.Connection-shaped wrapper over a psycopg connection."""

    def __init__(self, raw):
        self._raw = raw

    def execute(self, sql, params=()):
        translated, wants_id = translate_sql(sql)
        cursor = self._raw.cursor()
        cursor.execute(translated, tuple(params))
        lastrowid = None
        if wants_id:
            row = cursor.fetchone()
            lastrowid = row[0] if row else None
        return _Cursor(cursor, lastrowid)

    def executemany(self, sql, seq):
        translated, _ = translate_sql(sql)
        cursor = self._raw.cursor()
        cursor.executemany(translated, [tuple(p) for p in seq])
        return _Cursor(cursor)

    def executescript(self, script):
        cursor = self._raw.cursor()
        for statement in script.split(";"):
            if statement.strip():
                translated, _ = translate_sql(statement)
                cursor.execute(translated)
        return _Cursor(cursor)

    def commit(self):
        self._raw.commit()

    def rollback(self):
        self._raw.rollback()

    def close(self):
        self._raw.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        if exc_type is None:
            self.commit()
        else:
            self.rollback()
        return False


def connect_postgres(url, psycopg_module=None):
    if psycopg_module is None:
        try:
            import psycopg as psycopg_module
        except ImportError as exc:
            raise DatabaseConfigError(
                "DATABASE_URL is set for PostgreSQL but psycopg is not installed; "
                "install requirements-postgres.txt") from exc
    raw = psycopg_module.connect(url)
    return PostgresConnection(raw)


def connect_database(db_path, database_url="", psycopg_module=None):
    """PostgreSQL when DATABASE_URL is set, otherwise the SQLite default."""
    url = validate_database_url(database_url)
    if url:
        return connect_postgres(url, psycopg_module)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def integrity_error_types():
    """Exception types meaning a uniqueness/integrity conflict on either DB."""
    types = [sqlite3.IntegrityError]
    try:
        import psycopg
        types.append(psycopg.errors.IntegrityError)
    except Exception:
        pass
    return tuple(types)

    


def _cursor_execute(self, sql, params=()):
    translated, wants_id = translate_sql(sql)
    self._cursor.execute(translated, tuple(params))
    self.lastrowid = None
    if wants_id:
        row = self._cursor.fetchone()
        self.lastrowid = row[0] if row else None
    self.rowcount = self._cursor.rowcount
    return self


def _cursor_executemany(self, sql, seq):
    translated, _ = translate_sql(sql)
    self._cursor.executemany(translated, [tuple(p) for p in seq])
    self.rowcount = self._cursor.rowcount
    return self


def _cursor_executescript(self, script):
    for statement in script.split(";"):
        if statement.strip():
            translated, _ = translate_sql(statement)
            self._cursor.execute(translated)
    return self


def _cursor_close(self):
    self._cursor.close()


def _postgres_cursor(self):
    return _Cursor(self._raw.cursor())


# sqlite3 cursor API used by server.py (conn.cursor(), cur.execute(...)).
_Cursor.execute = _cursor_execute
_Cursor.executemany = _cursor_executemany
_Cursor.executescript = _cursor_executescript
_Cursor.close = _cursor_close
PostgresConnection.cursor = _postgres_cursor

























