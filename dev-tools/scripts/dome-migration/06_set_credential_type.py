#!/usr/bin/env python3
"""
06_set_credential_type.py — Post-migration step.

Gives each migrated issuance the configuration id of its own profile. The ETL (02)
copies credential_type as the legacy Issuer stored it (LEAR_CREDENTIAL_EMPLOYEE,
LEAR_CREDENTIAL_MACHINE, LABEL_CREDENTIAL), which no catalogue entry has, so the
filter by type of the portal never finds those rows.

The profile comes from the credential itself: its type and, for the LEAR ones, the
version named by its @context (PROFILES). Only credential_type changes (and version,
the optimistic lock): the credential, updated_at and last_changed_at stay as they are.
Rows that already carry a configuration id are never read.

A row is left as it is, and reported, when:
  - its JSON is invalid                                      (SKIPPED_INVALID_JSON)
  - its stored type is not one of the legacy names           (SKIPPED_UNKNOWN_STORED_TYPE)
  - its stored type and the type of its credential disagree  (SKIPPED_TYPE_MISMATCH)
  - no profile is known for its type and @context            (SKIPPED_NO_PROFILE),
    e.g. VerifiableCertification

Before running it on a tenant:
  - the Issuer must filter by type and format, ignoring the version (3.19.0);
  - the six legacy profiles (LEGACY_PROFILE_IDS) must be disabled in tenant_credential_profile. The portal shows a
    row with the profile of its id when it is published, and the legacy ones lack fields
    (e.g. the serial number). A real run stops if any is enabled (--allow-enabled skips it).

Everything is written in one transaction. Idempotent. To undo a real run, pass its
report to --rollback.

Only issuance_id and the types are logged or reported: credential_data_set is PII.

Usage:
    python 06_set_credential_type.py --dry-run
    python 06_set_credential_type.py
    python 06_set_credential_type.py --rollback reports/set_credential_type_<schema>_<stamp>.csv --dry-run
"""

import argparse
import csv
import json
import logging
import os
import sys
from collections import Counter
from datetime import datetime, timezone

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)-8s %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger(__name__)

EMPLOYEE = "LEARCredentialEmployee"
MACHINE  = "LEARCredentialMachine"
LABEL    = "gx:LabelCredential"

# Name stored by the legacy Issuer -> type inside the credential.
LEGACY_STORED_TYPES: dict[str, str] = {
    "LEAR_CREDENTIAL_EMPLOYEE": EMPLOYEE,
    "LEAR_CREDENTIAL_MACHINE":  MACHINE,
    "LABEL_CREDENTIAL":         LABEL,
}

# The six legacy profiles. All of them must be disabled in the tenant before a real run,
# whether the migrated rows use them or not: an enabled one is still published.
LEGACY_PROFILE_IDS: tuple[str, ...] = (
    "learcredential.employee.w3c.1",
    "learcredential.employee.w3c.2",
    "learcredential.employee.w3c.3",
    "learcredential.machine.w3c.1",
    "learcredential.machine.w3c.2",
    "gx.labelcredential.w3c.1",
)

# (type, end of one of its @context) -> configuration id. The label has a single legacy
# profile, whatever its @context.
PROFILES: list[tuple[str, str, str]] = [
    (EMPLOYEE, "/lear_credential_employee/w3c/v3",          "learcredential.employee.w3c.3"),
    (EMPLOYEE, "/2025/credentials/learcredentialemployee/v2", "learcredential.employee.w3c.2"),
    # DOME v1 (tmf_* powers) has no profile of its own: w3c.2 is the closest one, the only
    # one whose schema admits those fields. learcredential.employee.w3c.1 describes v3.
    (EMPLOYEE, "/credentials/learcredentialemployee/v1",     "learcredential.employee.w3c.2"),
    (EMPLOYEE, "/2022/credentials/learcredential/v1",        "learcredential.employee.w3c.2"),
    (MACHINE,  "/lear_credential_machine/w3c/v2",            "learcredential.machine.w3c.2"),
    (MACHINE,  "/2025/credentials/learcredentialmachine/v2", "learcredential.machine.w3c.2"),
    (MACHINE,  "/2022/credentials/machine/v1",               "learcredential.machine.w3c.1"),
    (LABEL,    "",                                           "gx.labelcredential.w3c.1"),
]

OUTCOME_OK         = "OK"
OUTCOME_BAD_JSON   = "SKIPPED_INVALID_JSON"
OUTCOME_UNKNOWN    = "SKIPPED_UNKNOWN_STORED_TYPE"
OUTCOME_MISMATCH   = "SKIPPED_TYPE_MISMATCH"
OUTCOME_NO_PROFILE = "SKIPPED_NO_PROFILE"

REPORT_FIELDS = ["issuance_id", "outcome", "old_type", "new_type", "vc_type", "context"]

# ── Resolution ────────────────────────────────────────────────────────────────


def _strings(value: object) -> list[str]:
    values = value if isinstance(value, list) else [value]
    return [v for v in values if isinstance(v, str)]


def resolve_profile(stored_type: str | None, credential_data_set: str | None) -> dict[str, str]:
    """The outcome for a row, the new type when there is one, and what it was decided on."""
    result = {"outcome": OUTCOME_BAD_JSON, "new_type": "", "vc_type": "", "context": ""}
    try:
        document = json.loads(credential_data_set or "")
    except (json.JSONDecodeError, TypeError):
        return result
    credential = document.get("vc", document) if isinstance(document, dict) else None
    if not isinstance(credential, dict):
        return result

    types    = [t for t in _strings(credential.get("type")) if t != "VerifiableCredential"]
    contexts = [c for c in _strings(credential.get("@context")) if "www.w3.org/" not in c]
    result["vc_type"] = " ".join(types)
    result["context"] = " ".join(contexts)

    expected = LEGACY_STORED_TYPES.get(stored_type or "")
    if expected is None:
        result["outcome"] = OUTCOME_UNKNOWN
    elif expected not in types:
        result["outcome"] = OUTCOME_MISMATCH
    else:
        matches = {
            config_id for vc_type, suffix, config_id in PROFILES
            if vc_type == expected and (not suffix or any(c.endswith(suffix) for c in contexts))
        }
        # More than one would be a guess: the row is left for review.
        if len(matches) == 1:
            result["outcome"], result["new_type"] = OUTCOME_OK, matches.pop()
        else:
            result["outcome"] = OUTCOME_NO_PROFILE
    return result


# ── Report ────────────────────────────────────────────────────────────────────


def write_report(rows: list[dict], name: str, schema: str, dry_run: bool, output_dir: str) -> str:
    os.makedirs(output_dir, exist_ok=True)
    stamp  = datetime.now(tz=timezone.utc).strftime("%Y%m%d_%H%M%S")
    suffix = "_dry-run" if dry_run else ""
    path   = os.path.join(output_dir, f"{name}_{schema}_{stamp}{suffix}.csv")
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=REPORT_FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    return path


def read_report(path: str) -> list[dict]:
    with open(path, newline="", encoding="utf-8") as fh:
        return [row for row in csv.DictReader(fh) if row["outcome"] == OUTCOME_OK]


# ── Database ──────────────────────────────────────────────────────────────────


def enabled_profiles(cur, config_ids: set[str]) -> list[str]:
    import config

    cur.execute(
        f"SELECT credential_configuration_id FROM {config.qualified('tenant_credential_profile')} "
        "WHERE enabled AND credential_configuration_id = ANY(%s) ORDER BY 1",
        (sorted(config_ids),),
    )
    return [row[0] for row in cur.fetchall()]


def change_types(conn, changes: list[tuple[str, str, str]]) -> int:
    """
    (issuance_id, from, to), all or nothing. A row that no longer has the type it was read
    with is not touched. version goes up so that a concurrent save of the Issuer, which
    writes the whole row, fails instead of bringing the old type back.
    """
    import config
    import psycopg2.extras

    with conn, conn.cursor() as cur:
        updated = psycopg2.extras.execute_values(
            cur,
            f"UPDATE {config.TARGET_TABLE} AS i SET credential_type = c.new_type, version = i.version + 1 "
            "FROM (VALUES %s) AS c (issuance_id, old_type, new_type) "
            "WHERE i.issuance_id = c.issuance_id::uuid AND i.credential_type = c.old_type "
            "RETURNING i.issuance_id",
            changes,
            page_size=config.CHUNK_SIZE,
            fetch=True,
        )
        # The search identifiers are declared by catalogue entry: the Issuer reindexes the
        # tenant in the background once this is empty (same as the ETL).
        if updated:
            cur.execute(f"DELETE FROM {config.INDEX_STATE_TABLE}")
    return len(updated)


# ── Main logic ────────────────────────────────────────────────────────────────


def connect():
    import config

    log.info("Connecting to target DB (%s:%s/%s)…", config.DB_HOST, config.DB_PORT, config.DB_NAME)
    conn = config.get_db_connection()
    if not config.verify_schema(conn):
        conn.close()
        log.error("Schema '%s' does not exist in the target database.", config.TARGET_SCHEMA)
        sys.exit(2)
    conn.rollback()
    return conn


def print_groups(rows: list[dict]) -> None:
    groups = Counter((r["old_type"], r["new_type"] or r["outcome"], r["context"]) for r in rows)
    for (old_type, result, context), n in sorted(groups.items()):
        print(f"    {n:>5}  {old_type} -> {result}")
        print(f"           {context or '(no @context besides the W3C one)'}")


def run(dry_run: bool, allow_enabled: bool) -> int:
    import config

    conn = connect()
    try:
        with conn, conn.cursor() as cur:
            cur.execute(
                "SELECT issuance_id::text, credential_type, credential_data_set "
                f"FROM {config.TARGET_TABLE} "
                r"WHERE credential_type IS NULL OR credential_type !~ '\.[0-9]+$' ORDER BY issuance_id"
            )
            rows = [
                {"issuance_id": issuance_id, "old_type": stored or "", **resolve_profile(stored, data)}
                for issuance_id, stored, data in cur
            ]
            cur.execute(f"SELECT COUNT(*) FROM {config.TARGET_TABLE}")
            total = cur.fetchone()[0]
            enabled = enabled_profiles(cur, set(LEGACY_PROFILE_IDS))

        changes = [(r["issuance_id"], r["old_type"], r["new_type"]) for r in rows if r["outcome"] == OUTCOME_OK]
        blocked = bool(enabled) and not allow_enabled
        # Before writing: without its report a real run cannot be rolled back.
        report = write_report(rows, "set_credential_type", config.TARGET_SCHEMA, dry_run or blocked, config.REPORT_OUTPUT_DIR)
        updated = 0 if dry_run or blocked or not changes else change_types(conn, changes)
    finally:
        conn.close()

    skipped = len(rows) - len(changes)
    print(f"\n─── 06_set_credential_type  summary {'[DRY-RUN] ' if dry_run else ''}─────────")
    print(f"  Schema                 : {config.TARGET_SCHEMA}")
    print(f"  Rows in issuance       : {total}")
    print(f"  With a configuration id: {total - len(rows)}  (not touched)")
    print(f"  Without one            : {len(rows)}")
    print_groups(rows)
    print(f"  To update              : {len(changes)}")
    print(f"  Rows updated           : {updated}")
    print(f"  Rows skipped (review)  : {skipped}")
    print(f"  Report                 : {report}")
    if enabled:
        print(f"  {'STOPPED' if blocked and not dry_run else 'WARNING'}: legacy profiles enabled in the tenant: {', '.join(enabled)}")
        print("  Disable them first, or the portal will show these rows with fewer fields.")
    if dry_run:
        print("  (No rows were written — dry-run mode)")
    print("─────────────────────────────────────────────────────")

    if blocked and not dry_run:
        return 2
    if not dry_run and updated != len(changes):
        log.error("%d rows changed while the script was running: run it again.", len(changes) - updated)
        return 1
    return 1 if skipped else 0


def rollback(report: str, dry_run: bool) -> int:
    import config

    if report.endswith("_dry-run.csv") or f"_{config.TARGET_SCHEMA}_" not in os.path.basename(report):
        log.error("Not the report of a real run on '%s': %s", config.TARGET_SCHEMA, report)
        return 2
    changes = [(r["issuance_id"], r["new_type"], r["old_type"]) for r in read_report(report)]
    conn = connect()
    try:
        restored = 0 if dry_run or not changes else change_types(conn, changes)
    finally:
        conn.close()
    print(f"\n─── 06_set_credential_type  rollback {'[DRY-RUN] ' if dry_run else ''}────────")
    print(f"  Rows in the report : {len(changes)}")
    print(f"  Rows restored      : {restored}")
    print("─────────────────────────────────────────────────────")
    return 0 if dry_run or restored == len(changes) else 1


def main() -> None:
    # Windows uses cp1252 when output is redirected; see 05_backfill_created_at.py.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")

    parser = argparse.ArgumentParser(description="Set the configuration id of the migrated issuances (post-migration step).")
    parser.add_argument("--dry-run", action="store_true", help="Report what would change without writing to the database.")
    parser.add_argument("--allow-enabled", action="store_true", help="Run even if the tenant has the legacy profiles enabled.")
    parser.add_argument("--rollback", metavar="REPORT", help="Restore the types changed by a real run, from its report.")
    args = parser.parse_args()
    sys.exit(rollback(args.rollback, args.dry_run) if args.rollback else run(args.dry_run, args.allow_enabled))


if __name__ == "__main__":
    main()
