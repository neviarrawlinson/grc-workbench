"""Automated checks, reused from Neviar Rawlinson's governance-as-code project (MIT).

``validation/``, ``csv_import.py`` and ``controls/`` are copied from
https://github.com/neviarrawlinson/governance-as-code
(examples/machine-readable-control). The only edit is a relative import in
``validation/access_review.py``. Copy the files again to pick up new versions.
"""

import csv
import hashlib
import io
import json
import tempfile
from collections import Counter
from datetime import date, timedelta
from pathlib import Path

from .csv_import import TEMPLATE_COLUMNS, CsvImportError, load_accounts_csv
from .validation import access_review, validator

ROOT = Path(__file__).resolve().parent

CHECKS = {
    "mfa_enabled": {
        "label": "Multifactor authentication is on",
        "yaml": ROOT / "controls" / "ACP-001-03.yaml",
        "module": validator,
        "columns": "mfa_enabled",
    },
    "access_review_current": {
        "label": "Access reviews are up to date",
        "yaml": ROOT / "controls" / "ACP-001-04.yaml",
        "module": access_review,
        "columns": "last_access_review_date",
    },
}


# Both checks cover every active account, so the columns that narrow a check are left out.
LIST_COLUMNS = tuple(c for c in TEMPLATE_COLUMNS if c not in ("privileged", "remote_access", "sensitive_or_regulated_system_access"))
MADE_UP_ENDINGS = (".test", ".example", ".invalid", "example.com", "example.org", "example.net")


def example_rows(on: date) -> list[tuple]:
    """Made-up accounts that show every result: pass, fail, approved exception and not active."""
    recent, old, ahead = ((on - timedelta(days=30)).isoformat(), (on - timedelta(days=140)).isoformat(), (on + timedelta(days=90)).isoformat())
    none = ("",) * 7
    return [
        ("USR-001", "admin@example.test", "yes", "yes", recent) + none,
        ("USR-002", "nurse@example.test", "yes", "yes", recent) + none,
        ("USR-003", "front.desk@example.test", "yes", "no", recent) + none,
        ("USR-004", "old.reviewer@example.test", "yes", "yes", old) + none,
        ("USR-005", "former.employee@example.test", "no", "no", old) + none,
        ("SVC-001", "backup.service@example.test", "yes", "no", recent, "ACP-001-03", "EXC-001", "approved", "yes", "yes", "yes", ahead),
    ]


def looks_made_up(data: bytes) -> bool:
    """True if any username uses a domain reserved for examples, so it can't be real evidence."""
    try:
        rows = csv.DictReader(io.StringIO(data.decode("utf-8-sig")))
        rows.fieldnames = [(h or "").strip() for h in rows.fieldnames or []]
        return any((row.get("username") or "").strip().lower().endswith(MADE_UP_ENDINGS) for row in rows)
    except (UnicodeDecodeError, csv.Error):
        return False


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run_check(check: str, csv_bytes: bytes, csv_name: str, on: date) -> dict:
    """Run one check and return a self-describing evidence record."""
    spec = CHECKS[check]
    control = validator.load_control(spec["yaml"])
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "accounts.csv"
        path.write_bytes(csv_bytes)
        try:
            environment = load_accounts_csv(path, control["control"]["id"], check, scope=control["control"]["requirement"]["scope"])
        except UnicodeDecodeError as error:
            raise CsvImportError(["The file is not a UTF-8 CSV. Save it as CSV UTF-8 and try again."]) from error
    results = spec["module"].evaluate_environment(control, environment, on)
    counts = Counter(r.outcome for r in results)
    return {
        "check": check,
        "check_label": spec["label"],
        "evaluated_on": on.isoformat(),
        "outcome": "fail" if counts["FAIL"] else ("pass" if counts["PASS"] + counts["APPROVED_EXCEPTION"] else "not_applicable"),
        "counts": {k: counts.get(k, 0) for k in ("PASS", "FAIL", "APPROVED_EXCEPTION", "NOT_APPLICABLE")},
        "source": {
            "algorithm": "SHA-256",
            "control_definition": spec["yaml"].name,
            "control_sha256": _sha256(spec["yaml"].read_bytes()),
            "accounts_file": csv_name,
            "accounts_sha256": _sha256(csv_bytes),
            "validator_sha256": _sha256(Path(spec["module"].__file__).read_bytes()),
        },
        "results": [
            {"account_id": r.account_id, "username": r.username, "outcome": r.outcome, "reason": r.reason}
            for r in results
        ],
    }


def to_json(record: dict) -> bytes:
    return (json.dumps(record, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
