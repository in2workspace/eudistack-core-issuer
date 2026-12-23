"""
08_reissue_drafts.py — Reissue, as new issuances, the DRAFT issuances selected by 07_select_drafts_to_reissue.py.

Each row of the selection becomes one POST to the Issuance API of the tenant
(POST <issuer>/api/v1/issuances), with delivery by e-mail: the person receives a new credential
offer, as if the issuance were requested today. The old issuance stays WITHDRAWN as history.
Nothing is written to the database directly: the Issuer signs, assigns the status list entry,
audits and sends the e-mail as in any issuance.

When: after the DNS switch of the migration, once validated (guide §3.6). Before it, the offers
would point to the provisional address of the wallet, and the passkeys created there stop working.

Access token: an access token of the Verifier of the environment (client_credentials with a
LEARCredentialMachine, as the Issuance API guide explains), in the environment variable
ISSUER_ACCESS_TOKEN. Never on the command line. The caller must be recognized as administrator
of the tenant: it issues for other organizations (field organization) and may delegate
Onboarding/Execute. Tokens are short-lived: run in batches (--limit) and continue with --resume.

Safety:
  - Dry run by default: validates every row and shows what would be sent. --execute sends.
  - X-Idempotency-Key derived from the old issuance id: a repeated request (a retry, a rerun
    while the Issuer still keeps the key) returns the same issuance instead of a second one.
  - --resume <report> skips the rows already reissued in a previous run. Use it for every run
    after the first one: the Issuer keeps idempotency keys only for a while.
  - Stops at the first 401 or 403 (token expired or without the power): the report says
    where to continue from.
  - No personal data on the screen; the report holds ids and outcomes only.

Usage:
    export ISSUER_ACCESS_TOKEN=...            # PowerShell: $env:ISSUER_ACCESS_TOKEN = "..."
    python 08_reissue_drafts.py reports/reissue_selection_<ts>.csv \\
        --issuances-url https://<tenant host>/issuer/api/v1/issuances            # dry run
    python 08_reissue_drafts.py <selection> --issuances-url <url> --execute --limit 20
    python 08_reissue_drafts.py <selection> --issuances-url <url> --execute \\
        --resume reports/reissue_report_<ts>.csv

Report: reissue_report_<ts>.csv (procedure_id, idempotency_key, outcome, http_status,
issuance_id, error). Keep it: it links each old issuance with its new one.

Exit code: 0 = all rows reissued (or the dry run found no problem); 1 = some row failed or is
invalid; 2 = stopped (no token, 401/403, input not readable).
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import uuid
from collections import Counter
from datetime import datetime, timezone

# Fixed namespace: the same old issuance always gives the same idempotency key.
KEY_NAMESPACE = uuid.UUID("6f1b8a52-6a8e-4c63-9d57-5d0e4b2c9a01")
CONFIG_IDS = {"learcredential.employee.w3c.4", "learcredential.machine.w3c.3"}
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
RETRYABLE = {429, 500, 502, 503, 504}
REPORT_COLUMNS = ["procedure_id", "idempotency_key", "outcome", "http_status", "issuance_id", "error"]


def idempotency_key(procedure_id: str) -> str:
    return str(uuid.uuid5(KEY_NAMESPACE, f"dome-reissue:{procedure_id}"))


def body_of(row: dict) -> dict:
    return {
        "credential_configuration_id": row["credential_configuration_id"],
        "payload": json.loads(row["payload"]),
        "delivery": "email",
        "email": row["delivery_email"],
        "organization": row["organization"],
    }


def problem_of(row: dict) -> str | None:
    """Why a row cannot be sent, or None."""
    if row.get("credential_configuration_id") not in CONFIG_IDS:
        return f"unexpected credential_configuration_id {row.get('credential_configuration_id')!r}"
    if not EMAIL_RE.match(row.get("delivery_email") or ""):
        return "delivery_email missing or malformed"
    if not row.get("organization"):
        return "organization missing"
    try:
        payload = json.loads(row.get("payload") or "")
    except ValueError:
        return "payload is not JSON"
    if not isinstance(payload, dict) or not all(isinstance(payload.get(k), (dict, list)) for k in ("mandator", "mandatee", "power")):
        return "payload without mandator, mandatee or power"
    if payload["mandator"].get("organizationIdentifier") != row["organization"]:
        return "organization differs from mandator.organizationIdentifier"
    return None


def error_of(raw: bytes) -> str:
    """The error code of a problem response, never its whole body."""
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return ""
    if isinstance(data, dict):
        for field in ("error", "type", "title", "code"):
            if isinstance(data.get(field), str):
                return data[field][:120]
    return ""


def post(url: str, token: str, body: dict, key: str, timeout: int) -> tuple[int, str, str]:
    """(http status, issuance id, error)."""
    request = urllib.request.Request(
        url, data=json.dumps(body).encode("utf-8"), method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json",
                 "Authorization": f"Bearer {token}", "X-Idempotency-Key": key})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            location = response.headers.get("Location") or ""
            return response.status, location.rstrip("/").rsplit("/", 1)[-1] if location else "", ""
    except urllib.error.HTTPError as exc:
        return exc.code, "", error_of(exc.read())
    except (urllib.error.URLError, TimeoutError) as exc:
        return 0, "", f"connection: {getattr(exc, 'reason', exc)}"[:120]


def send(url, token, body, key, timeout, retries=3):
    status, issuance_id, error = post(url, token, body, key, timeout)
    attempt = 1
    while (status == 0 or status in RETRYABLE) and attempt <= retries:
        time.sleep(2 ** attempt)
        status, issuance_id, error = post(url, token, body, key, timeout)
        attempt += 1
    return status, issuance_id, error


def done_in(report_path: str) -> set[str]:
    with open(report_path, encoding="utf-8", newline="") as fh:
        return {r["procedure_id"] for r in csv.DictReader(fh) if r.get("outcome") == "OK"}


def run(args) -> int:
    try:
        with open(args.selection, encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
    except OSError as exc:
        print(f"ERROR: cannot read {args.selection}: {exc}", file=sys.stderr)
        return 2
    if rows and "payload" not in rows[0]:
        print("ERROR: not a selection of 07_select_drafts_to_reissue.py (no payload column)", file=sys.stderr)
        return 2

    already = done_in(args.resume) if args.resume else set()
    pending = [r for r in rows if r["procedure_id"] not in already]
    if args.limit:
        pending = pending[: args.limit]
    invalid = [(r, p) for r in pending if (p := problem_of(r))]

    print("─── 08_reissue_drafts  plan ────────────────────────────")
    print(f"  Mode                   : {'EXECUTE (sends e-mails)' if args.execute else 'DRY RUN (nothing is sent)'}")
    print(f"  Issuance API           : {args.issuances_url}")
    print(f"  Rows in the selection  : {len(rows)}")
    print(f"  Already reissued       : {len(already)}{' (from ' + args.resume + ')' if args.resume else ''}")
    print(f"  This run               : {len(pending)}")
    for config_id, n in sorted(Counter(r['credential_configuration_id'] for r in pending).items()):
        print(f"    {config_id:<32}: {n}")
    print(f"  Invalid rows           : {len(invalid)}")
    for row, problem in invalid:
        print(f"    {row['procedure_id']}: {problem}")
    print("────────────────────────────────────────────────────────")

    if not args.execute:
        if pending and not invalid:
            print("Dry run: nothing sent. First body, with its personal data hidden:")
            sample = body_of(pending[0])
            sample["email"] = "***"
            for part in ("mandator", "mandatee"):
                sample["payload"][part] = {k: "***" for k in sample["payload"][part]}
            print(json.dumps(sample, indent=2, ensure_ascii=False))
        return 1 if invalid else 0
    if invalid:
        print("Stopped: fix or remove the invalid rows before sending.", file=sys.stderr)
        return 1
    token = os.environ.get("ISSUER_ACCESS_TOKEN", "").strip()
    if not token:
        print("Stopped: set ISSUER_ACCESS_TOKEN (access token of the Verifier).", file=sys.stderr)
        return 2
    if not pending:
        print("Nothing to send.")
        return 0
    if not args.yes:
        answer = input(f"Type REISSUE to send {len(pending)} issuances (real e-mails): ")
        if answer.strip() != "REISSUE":
            print("Cancelled.")
            return 1

    os.makedirs(args.out_dir, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    report_path = os.path.join(args.out_dir, f"reissue_report_{stamp}.csv")
    outcomes = Counter()
    stopped = False
    with open(report_path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=REPORT_COLUMNS)
        writer.writeheader()
        # Rows reissued in earlier runs, so that this report alone is enough to --resume.
        for procedure_id in sorted(already):
            writer.writerow({"procedure_id": procedure_id, "idempotency_key": idempotency_key(procedure_id),
                             "outcome": "OK", "http_status": "", "issuance_id": "", "error": "earlier run"})
        for i, row in enumerate(pending, 1):
            key = idempotency_key(row["procedure_id"])
            status, issuance_id, error = send(args.issuances_url, token, body_of(row), key, args.timeout)
            outcome = "OK" if 200 <= status < 300 else "ERROR"
            outcomes[outcome] += 1
            writer.writerow({"procedure_id": row["procedure_id"], "idempotency_key": key, "outcome": outcome,
                             "http_status": status, "issuance_id": issuance_id, "error": error})
            fh.flush()
            print(f"  [{i}/{len(pending)}] {row['procedure_id']} -> {status} {issuance_id or error}")
            if status in (401, 403):
                print(f"Stopped at HTTP {status}: token expired or without the power. "
                      f"Get a new token and continue with --resume {report_path}", file=sys.stderr)
                stopped = True
                break
            if args.delay:
                time.sleep(args.delay)

    print("─── 08_reissue_drafts  result ──────────────────────────")
    print(f"  Reissued (OK)          : {outcomes['OK']}")
    print(f"  Failed (ERROR)         : {outcomes['ERROR']}")
    print(f"  Report                 : {report_path}")
    print("────────────────────────────────────────────────────────")
    if stopped:
        return 2
    return 1 if outcomes["ERROR"] else 0


def main() -> None:
    # The summary uses box-drawing characters; a Windows console may not be UTF-8.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="Reissue the selected DRAFT issuances through the Issuance API.")
    parser.add_argument("selection", help="reissue_selection_<ts>.csv of 07_select_drafts_to_reissue.py")
    parser.add_argument("--issuances-url", required=True,
                        help="Issuance API of the tenant, e.g. https://<tenant host>/issuer/api/v1/issuances")
    parser.add_argument("--execute", action="store_true", help="Send the issuances. Without it, dry run.")
    parser.add_argument("--yes", action="store_true", help="With --execute, do not ask for confirmation.")
    parser.add_argument("--limit", type=int, default=0, help="Send at most N rows in this run.")
    parser.add_argument("--resume", help="Report of an earlier run: its OK rows are not sent again.")
    parser.add_argument("--delay", type=float, default=1.0, help="Seconds between requests (default 1).")
    parser.add_argument("--timeout", type=int, default=60, help="Seconds per request (default 60).")
    parser.add_argument("--out-dir", default="./reports/", help="Where to write the report (default ./reports/).")
    args = parser.parse_args()
    if not args.issuances_url.startswith("https://") and "localhost" not in args.issuances_url \
            and "127.0.0.1" not in args.issuances_url:
        parser.error("--issuances-url must be https (or a local address for a rehearsal)")
    sys.exit(run(args))


if __name__ == "__main__":
    main()
