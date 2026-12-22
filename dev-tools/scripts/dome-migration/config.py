"""
config.py — All runtime configuration read from environment variables or .env file.
No values are hardcoded. Load a .env file locally with python-dotenv before importing.
"""

import os
import re

from dotenv import load_dotenv

load_dotenv()


def _require(name: str) -> str:
    val = os.environ.get(name, "").strip()
    if not val:
        raise EnvironmentError(
            f"Required environment variable '{name}' is not set. "
            "Check your .env file or shell environment."
        )
    return val


# ── Target database (EUDIStack / AWS replica) ─────────────────────────────────
DB_HOST     = _require("DB_HOST")
DB_PORT     = int(os.environ.get("DB_PORT", "5432"))
DB_NAME     = _require("DB_NAME")
DB_USER     = _require("DB_USER")
DB_PASSWORD = _require("DB_PASSWORD")
# 'require' for AWS RDS (SSL mandatory). Use 'disable' only for local Docker.
DB_SSLMODE  = os.environ.get("DB_SSLMODE", "prefer")

# ── File paths ────────────────────────────────────────────────────────────────
CSV_INPUT_PATH    = os.environ.get("CSV_INPUT_PATH", "")
REPORT_OUTPUT_DIR = os.environ.get("REPORT_OUTPUT_DIR", "./reports/")

# ── Target tenant ─────────────────────────────────────────────────────────────
# Issuer schema of the destination tenant: <tenant-slug>_issuer. Tenant slugs may
# contain hyphens (e.g. dome-dev2_issuer), so every table name below is quoted.
# The pattern admits no quote, so quoting cannot be escaped.
SCHEMA_RE     = re.compile(r"^[a-z][a-z0-9_-]{0,62}$")
# Required, with no default: several tenants share the database (e.g. dome and dome-dev2
# on STG), and a default would load the data into the wrong one.
TARGET_SCHEMA = _require("TARGET_SCHEMA")
if not SCHEMA_RE.match(TARGET_SCHEMA):
    raise EnvironmentError(f"Invalid TARGET_SCHEMA: {TARGET_SCHEMA!r}")


def qualified(table: str) -> str:
    """Schema-qualified, quoted table name of the target tenant."""
    return f'"{TARGET_SCHEMA}".{table}'


# ── Migration constants ───────────────────────────────────────────────────────
CHUNK_SIZE    = 500
STAGING_TABLE = qualified("issuance_staging")
TARGET_TABLE  = qualified("issuance")
AUDIT_TABLE   = qualified("migration_audit")
INDEX_STATE_TABLE = qualified("search_identifier_index_state")


def verify_schema(conn) -> bool:
    """True if the target tenant schema exists in the database."""
    with conn.cursor() as cur:
        cur.execute(
            "SELECT 1 FROM information_schema.schemata WHERE schema_name = %s",
            (TARGET_SCHEMA,),
        )
        return cur.fetchone() is not None


def get_db_connection():
    """Return a new psycopg2 connection to the target database."""
    import psycopg2

    return psycopg2.connect(
        host=DB_HOST,
        port=DB_PORT,
        dbname=DB_NAME,
        user=DB_USER,
        password=DB_PASSWORD,
        sslmode=DB_SSLMODE,
        connect_timeout=10,
        options="-c statement_timeout=300000",
    )
