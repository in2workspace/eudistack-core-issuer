"""
07_select_drafts_to_reissue.py — Select and count the DRAFT issuances to reissue after the migration.

The ETL maps every source DRAFT to WITHDRAWN (status_mapping.py): an offer never redeemed. To
make up for it, the DRAFT issuances of the last days before the migration are issued again, as
new issuances, through the Issuance API (08_reissue_drafts.py). This script picks them.

It reads only the CSV exported from the source (credential_procedure.csv, runbook US05 §4.1),
the frozen picture of the moment of the migration. It does not connect to any database.

Selection, for each source row:
  - credential_status = 'DRAFT' and updated_at within [freeze time - days, freeze time].
    updated_at, not created_at: the legacy Issuer left created_at empty in almost every row.
  - LEAR_CREDENTIAL_EMPLOYEE -> learcredential.employee.w3c.4
    LEAR_CREDENTIAL_MACHINE  -> learcredential.machine.w3c.3
    Labels and any other type are left out: a label is not delivered by email but through
    the certification flow and the adapter.
  - The content is rebuilt in the shape the Issuance API takes (payload with mandator,
    mandatee and power at the top level), from the legacy credential: DOME v1 names
    (first_name, emailAddress, tmf_*) are translated; fields the current profile does not
    describe are dropped, and so are the old ids (the new issuance gets its own).
  - One per person: the same organization, type and mandatee (employee: e-mail; machine:
    domain) keep only the latest DRAFT.
  - Left out if the same person already got a VALID credential of that type and
    organization after the DRAFT.
  - Flagged, not left out: a selected row whose mandatee e-mail is also the mandatee e-mail of a
    VALID issuance of the source (any type, organization or date). Column 'review' of the
    selection names those issuances: check whether the credential really needs reissuing
    before reissuing it (remove the row from the selection if not).

NOTE — structure of the credentials. All the credentials issued in PRD of DOME during the last
month should have the same structure (the current one of the legacy Issuer 2.2.23: employee
lear_credential_employee/w3c/v3, machine lear_credential_machine/w3c/v2, flat, with mandator,
mandatee and power under credentialSubject.mandate). Check it in the rehearsal, with the
"Structures" part of the summary: one structure per type makes the conversion straightforward.
If a type shows more than one format (another @context, wrapped in "vc" or with the DOME v1
field names), review a sample of each before reissuing (exit code 1). Optional fields present
in some rows and not in others are normal and only reported.

Outputs (in --out-dir; they hold personal data — keep them out of the repository and delete
them when the reissue is finished):
  reissue_selection_<ts>.csv  the rows to reissue, with the request body of each one
  reissue_excluded_<ts>.csv   the DRAFT rows of the window that are left out, and why

Usage:
    python 07_select_drafts_to_reissue.py --csv credential_procedure.csv --freeze-time 2026-12-10T08:00:00Z
    python 07_select_drafts_to_reissue.py --csv credential_procedure.csv --freeze-time <T> --days 30 --out-dir <dir>

Exit code: 0 = selection done; 1 = done, but some type shows more than one structure (review);
2 = cannot read the input.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

CONFIG_BY_LEGACY_TYPE = {
    "LEAR_CREDENTIAL_EMPLOYEE": "learcredential.employee.w3c.4",
    "LEAR_CREDENTIAL_MACHINE": "learcredential.machine.w3c.3",
}
EMPLOYEE = "learcredential.employee.w3c.4"
MACHINE = "learcredential.machine.w3c.3"
# A later credential in one of these states means the person already got it.
ISSUED_STATES = {"VALID", "PEND_DOWNLOAD"}

MANDATOR_FIELDS = ("commonName", "country", "email", "organization", "organizationIdentifier", "serialNumber")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

SKIP_LABEL = "SKIPPED_LABEL"
SKIP_TYPE = "SKIPPED_OTHER_TYPE"
SKIP_JSON = "SKIPPED_INVALID_JSON"
SKIP_INCOMPLETE = "SKIPPED_INCOMPLETE"
SKIP_NO_EMAIL = "SKIPPED_NO_EMAIL"
SKIP_DUPLICATE = "SKIPPED_DUPLICATE"
SKIP_ISSUED = "SKIPPED_ALREADY_ISSUED"


# ── Parsing ───────────────────────────────────────────────────────────────────

def parse_ts(value: str) -> datetime | None:
    """Timestamps as psql exports them ('2026-12-02 01:00:00.071457+00') or ISO 8601."""
    if not value:
        return None
    text = value.strip().replace(" ", "T", 1)
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    if re.search(r"[+-]\d{2}$", text):
        text += ":00"
    try:
        ts = datetime.fromisoformat(text)
    except ValueError:
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)


def vc_of(decoded: str) -> tuple[dict, bool]:
    data = json.loads(decoded)
    if not isinstance(data, dict):
        raise ValueError("not an object")
    wrapped = isinstance(data.get("vc"), dict)
    return (data["vc"] if wrapped else data), wrapped


def mandate_of(vc: dict) -> dict:
    mandate = (vc.get("credentialSubject") or {}).get("mandate")
    if not isinstance(mandate, dict):
        raise ValueError("no credentialSubject.mandate")
    return mandate


def shape(value) -> str:
    """Key names only, never values: the structure of a credential."""
    if isinstance(value, dict):
        return "{" + ",".join(f"{k}:{shape(v)}" for k, v in sorted(value.items())) + "}"
    if isinstance(value, list):
        return "[" + "|".join(sorted({shape(v) for v in value})) + "]"
    return "."


LEGACY_NAMES = ("first_name", "last_name", "emailAddress", "tmf_type", "tmf_domain", "tmf_function", "tmf_action")


def format_of(legacy_type: str, vc: dict, wrapped: bool, mandate: dict) -> str:
    """The format of a credential: its @context, whether it is wrapped in "vc", and whether it uses
    the DOME v1 field names. Optional fields present or absent do not change it."""
    context = vc.get("@context")
    last = context[-1] if isinstance(context, list) and context else context
    names = "DOME v1 names" if any(f'"{n}"' in json.dumps(mandate) for n in LEGACY_NAMES) else "current names"
    return f"{legacy_type} · {last} · {'vc' if wrapped else 'flat'} · {names}"


# ── Conversion to the Issuance API payload ───────────────────────────────────

def text(value) -> str | None:
    if value is None:
        return None
    value = str(value).strip()
    return value or None


def clean(obj: dict) -> dict:
    return {k: v for k, v in obj.items() if v not in (None, "", [])}


def as_list(value) -> list:
    if value is None:
        return []
    return [str(v) for v in value] if isinstance(value, list) else [str(value)]


def convert_mandator(m: dict) -> dict:
    m = dict(m or {})
    m.setdefault("email", m.get("emailAddress"))
    return clean({k: text(m.get(k)) for k in MANDATOR_FIELDS})


def convert_power(powers) -> list:
    out = []
    for p in powers if isinstance(powers, list) else []:
        if not isinstance(p, dict):
            continue
        ptype = text(p.get("type") or p.get("tmf_type"))
        out.append(clean({
            "type": ptype.lower() if ptype else None,
            "domain": text(p.get("domain") or p.get("tmf_domain")),
            "function": text(p.get("function") or p.get("tmf_function")),
            "action": as_list(p.get("action") if p.get("action") is not None else p.get("tmf_action")),
        }))
    return out


def convert(config_id: str, mandate: dict) -> tuple[dict, str | None]:
    """(payload, missing field or None)."""
    mandator = convert_mandator(mandate.get("mandator"))
    raw = mandate.get("mandatee") or {}
    if config_id == EMPLOYEE:
        mandatee = clean({
            "firstName": text(raw.get("firstName") or raw.get("first_name")),
            "lastName": text(raw.get("lastName") or raw.get("last_name")),
            "email": text(raw.get("email") or raw.get("emailAddress")),
            "employeeId": text(raw.get("employeeId")),
        })
        required = ("firstName", "lastName", "email")
    else:
        mandatee = clean({"domain": text(raw.get("domain")), "ipAddress": text(raw.get("ipAddress"))})
        required = ("domain",)
    power = convert_power(mandate.get("power"))

    payload = {"mandator": mandator, "mandatee": mandatee, "power": power}
    if not mandator.get("organizationIdentifier"):
        return payload, "mandator.organizationIdentifier"
    for field in required:
        if not mandatee.get(field):
            return payload, f"mandatee.{field}"
    if not power or any(not (p.get("function") and p.get("action")) for p in power):
        return payload, "power"
    return payload, None


def mandatee_email(mandate: dict) -> str | None:
    """The mandatee e-mail of any LEAR credential, in lower case: employee (email, or emailAddress
    with the DOME v1 names) or machine (contact.email)."""
    raw = mandate.get("mandatee") or {}
    if not isinstance(raw, dict):
        return None
    contact = raw.get("contact") if isinstance(raw.get("contact"), dict) else {}
    email = text(raw.get("email") or raw.get("emailAddress") or contact.get("email"))
    return email.lower() if email else None


def person_key(config_id: str, payload: dict) -> tuple[str, str, str]:
    mandatee = payload["mandatee"]
    who = mandatee.get("email") if config_id == EMPLOYEE else mandatee.get("domain")
    return config_id, (payload["mandator"].get("organizationIdentifier") or "").lower(), (who or "").lower()


# ── Main ──────────────────────────────────────────────────────────────────────

def run(csv_path: str, freeze: datetime, days: int, out_dir: str) -> int:
    since = freeze - timedelta(days=days)
    csv.field_size_limit(2**31 - 1)  # credential_decoded is large; the C long limit of Windows
    try:
        with open(csv_path, encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
    except OSError as exc:
        print(f"ERROR: cannot read {csv_path}: {exc}", file=sys.stderr)
        return 2
    if rows and "credential_decoded" not in rows[0]:
        print("ERROR: not the credential_procedure export (no credential_decoded column)", file=sys.stderr)
        return 2

    selected: dict[tuple, dict] = {}
    excluded: list[dict] = []
    issued: dict[tuple, datetime] = {}
    valid_by_email: dict[str, list[str]] = defaultdict(list)
    structures: dict[str, Counter] = defaultdict(Counter)
    variants: dict[str, Counter] = defaultdict(Counter)
    after_freeze = 0

    def exclude(row, ts, reason, detail=""):
        excluded.append({"procedure_id": row["procedure_id"], "legacy_type": row["credential_type"],
                         "updated_at": ts.isoformat() if ts else "", "reason": reason, "detail": detail})

    for row in rows:
        status = row["credential_status"]
        legacy_type = row["credential_type"]
        ts = parse_ts(row["updated_at"]) or parse_ts(row["created_at"])
        config_id = CONFIG_BY_LEGACY_TYPE.get(legacy_type)

        # VALID issuances by mandatee e-mail, whatever their type: a selected row whose mandatee
        # already has one is flagged for review.
        if status == "VALID":
            try:
                vc, _ = vc_of(row["credential_decoded"])
                email = mandatee_email(mandate_of(vc))
                if email:
                    valid_by_email[email].append(row["procedure_id"])
            except (ValueError, KeyError, TypeError):
                pass

        # Credentials the person already got, to leave out a DRAFT they no longer need.
        if status in ISSUED_STATES and config_id and ts:
            try:
                vc, _ = vc_of(row["credential_decoded"])
                payload, _ = convert(config_id, mandate_of(vc))
                key = person_key(config_id, payload)
                issued[key] = max(ts, issued.get(key, ts))
            except (ValueError, KeyError, TypeError):
                pass
            continue

        if status != "DRAFT" or ts is None or ts < since:
            continue
        if ts > freeze:
            after_freeze += 1
        if legacy_type == "LABEL_CREDENTIAL":
            exclude(row, ts, SKIP_LABEL)
            continue
        if not config_id:
            exclude(row, ts, SKIP_TYPE, legacy_type)
            continue
        try:
            vc, wrapped = vc_of(row["credential_decoded"])
            mandate = mandate_of(vc)
        except (ValueError, KeyError, TypeError) as exc:
            exclude(row, ts, SKIP_JSON, str(exc)[:80])
            continue

        structure = format_of(legacy_type, vc, wrapped, mandate)
        structures[legacy_type][structure] += 1
        variants[legacy_type][shape(mandate)] += 1
        payload, missing = convert(config_id, mandate)
        if missing:
            exclude(row, ts, SKIP_INCOMPLETE, missing)
            continue
        email = text(row.get("email")) or payload["mandatee"].get("email")
        if not email or not EMAIL_RE.match(email):
            exclude(row, ts, SKIP_NO_EMAIL)
            continue

        key = person_key(config_id, payload)
        candidate = {
            "procedure_id": row["procedure_id"], "legacy_type": legacy_type, "credential_configuration_id": config_id,
            "organization": payload["mandator"]["organizationIdentifier"], "delivery_email": email,
            "updated_at": ts.isoformat(), "structure": hashlib.sha256(structure.encode()).hexdigest()[:10],
            "payload": json.dumps(payload, ensure_ascii=False, separators=(",", ":")), "_ts": ts,
        }
        kept = selected.get(key)
        if kept is None or ts > kept["_ts"]:
            if kept is not None:
                exclude({"procedure_id": kept["procedure_id"], "credential_type": kept["legacy_type"]},
                        kept["_ts"], SKIP_DUPLICATE, f"kept {row['procedure_id']}")
            selected[key] = candidate
        else:
            exclude(row, ts, SKIP_DUPLICATE, f"kept {kept['procedure_id']}")

    final = []
    for key, candidate in selected.items():
        later = issued.get(key)
        if later and later >= candidate["_ts"]:
            exclude({"procedure_id": candidate["procedure_id"], "credential_type": candidate["legacy_type"]},
                    candidate["_ts"], SKIP_ISSUED)
        else:
            final.append(candidate)
    final.sort(key=lambda c: (c["credential_configuration_id"], c["_ts"]))

    to_review = 0
    for candidate in final:
        email = mandatee_email(json.loads(candidate["payload"]))
        others = [pid for pid in valid_by_email.get(email or "", []) if pid != candidate["procedure_id"]]
        if others:
            to_review += 1
            candidate["review"] = ("mandatee e-mail also in VALID issuance(s) " + " ".join(others)
                                   + ": check whether this credential really needs reissuing before reissuing it")

    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    sel_path = os.path.join(out_dir, f"reissue_selection_{stamp}.csv")
    exc_path = os.path.join(out_dir, f"reissue_excluded_{stamp}.csv")
    sel_cols = ["procedure_id", "legacy_type", "credential_configuration_id", "organization",
                "delivery_email", "updated_at", "structure", "review", "payload"]
    with open(sel_path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=sel_cols, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(final)
    with open(exc_path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=["procedure_id", "legacy_type", "updated_at", "reason", "detail"])
        writer.writeheader()
        writer.writerows(excluded)

    several = {t: c for t, c in structures.items() if len(c) > 1}
    print("─── 07_select_drafts_to_reissue  summary ───────────────")
    print(f"  Window (updated_at)    : {since.isoformat()} .. {freeze.isoformat()} ({days} days)")
    print(f"  To reissue             : {len(final)}")
    for config_id, n in sorted(Counter(c["credential_configuration_id"] for c in final).items()):
        print(f"    {config_id:<32}: {n}")
    print(f"  Left out               : {len(excluded)}")
    for reason, n in sorted(Counter(e["reason"] for e in excluded).items()):
        print(f"    {reason:<32}: {n}")
    if to_review:
        print(f"  WARNING: {to_review} selected rows have a mandatee e-mail that is also in a VALID issuance:"
              " check whether each credential really needs reissuing before reissuing it"
              " (column 'review' of the selection; remove the row if not).")
    if after_freeze:
        print(f"  WARNING: {after_freeze} DRAFT rows changed after the freeze time: is the source frozen, and is the freeze time right?")
    print("  Structures (formats by type; one per type expected, see the NOTE in this script):")
    for legacy_type, counter in sorted(structures.items()):
        for structure, n in counter.most_common():
            sid = hashlib.sha256(structure.encode()).hexdigest()[:10]
            _, context, wrap, names = structure.split(" · ")
            print(f"    {legacy_type:<26} {sid}  {n:>5}  {context} ({wrap}, {names})")
        if len(variants[legacy_type]) > 1:
            print(f"    {'':<26} {len(variants[legacy_type])} sets of fields (optional fields present or not): information only")
    if several:
        print("  WARNING: more than one format for " + ", ".join(sorted(several))
              + ": review a sample of each (column 'structure' of the selection) before reissuing.")
    print(f"  Selection              : {sel_path}")
    print(f"  Left out               : {exc_path}")
    print("  Both files hold personal data: keep them out of the repository and delete them when done.")
    print("────────────────────────────────────────────────────────")
    return 1 if several else 0


def main() -> None:
    # The summary uses box-drawing characters; a Windows console may not be UTF-8.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="Select the DRAFT issuances to reissue after the DOME migration.")
    parser.add_argument("--csv", required=True, help="credential_procedure.csv exported from the source (runbook US05 §4.1).")
    parser.add_argument("--freeze-time", required=True,
                        help="Moment the source was frozen for the migration, ISO 8601 (e.g. 2026-12-10T08:00:00Z).")
    parser.add_argument("--days", type=int, default=30, help="Days before the freeze time (default 30).")
    parser.add_argument("--out-dir", default="./reports/", help="Where to write the two CSV (default ./reports/).")
    args = parser.parse_args()

    freeze = parse_ts(args.freeze_time)
    if freeze is None:
        parser.error(f"invalid --freeze-time: {args.freeze_time!r}")
    if args.days <= 0:
        parser.error("--days must be positive")
    sys.exit(run(args.csv, freeze, args.days, args.out_dir))


if __name__ == "__main__":
    main()
