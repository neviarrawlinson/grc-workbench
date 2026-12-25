"""The rules: how control health, framework support and findings are worked out."""

import csv
import hashlib
import io
import json
import re
import uuid
from datetime import date, timedelta
from pathlib import Path

import yaml

from . import engine
from .db import log, set_setting, setting

DATA = Path(__file__).resolve().parent / "data"

LEVELS = ("low", "medium", "high", "critical")
DUE_DAYS = {"critical": 14, "high": 30, "medium": 60, "low": 90}
REF_PREFIX = {"risks": "RISK", "findings": "FND", "evidence": "EVD", "policies": "POL", "vendors": "VEN"}

HEALTH = {
    "effective": "Effective",
    "failing": "Failing",
    "stale": "Needs testing",
    "not_ready": "Not in place",
    "not_applicable": "Not applicable",
}
SUPPORT = {"supported": "Supported", "partial": "Partly supported", "gap": "No control", "excluded": "Not applicable"}


class RuleError(ValueError):
    """A request the rules do not allow, worded for the person who made it."""


def today() -> date:
    return date.today()


def next_ref(db, kind: str) -> str:
    prefix = REF_PREFIX[kind]
    numbers = [
        int(m.group(1))
        for row in db.execute(f"SELECT ref FROM {kind}")
        if (m := re.fullmatch(rf"{prefix}-(\d+)", row["ref"]))
    ]
    return f"{prefix}-{max(numbers, default=0) + 1:03d}"


def score_level(score: int) -> str:
    return "critical" if score >= 15 else "high" if score >= 10 else "medium" if score >= 5 else "low"


# Control health -----------------------------------------------------------


def control_states(db, on: date | None = None) -> dict[int, dict]:
    """Work out the health of every active control.

    A control only counts as effective when it is in place, its latest test
    passed within the testing interval, and it has evidence that is still valid.
    """
    on = on or today()
    latest = {}
    for row in db.execute("SELECT * FROM tests ORDER BY tested_on, id"):
        latest[row["control_id"]] = row
    current = {
        row["control_id"]: row["n"]
        for row in db.execute(
            "SELECT control_id, COUNT(*) n FROM evidence_controls JOIN evidence e ON e.id = evidence_id "
            "WHERE e.archived = 0 AND e.valid_until >= ? GROUP BY control_id",
            (on.isoformat(),),
        )
    }
    states = {}
    for control in db.execute("SELECT * FROM controls WHERE archived = 0 ORDER BY ref"):
        test = latest.get(control["id"])
        due = date.fromisoformat(test["tested_on"]) + timedelta(days=control["test_every_days"]) if test else None
        reasons = []
        if control["status"] == "not_applicable":
            health = "not_applicable"
            reasons.append(control["status_reason"] or "Marked as not applicable.")
        elif control["status"] != "in_place":
            health = "not_ready"
            reasons.append("Not started." if control["status"] == "not_started" else "Still being put in place.")
        elif test and test["result"] == "fail":
            health = "failing"
            reasons.append(f"The latest test, on {test['tested_on']}, failed.")
        else:
            if not test:
                reasons.append("It has never been tested.")
            elif due < on:
                reasons.append(f"The last passing test was on {test['tested_on']}, and a new one was due by {due.isoformat()}.")
            if not current.get(control["id"]):
                reasons.append("It has no evidence that is still valid.")
            health = "stale" if reasons else "effective"
            if not reasons:
                reasons.append(f"Passed on {test['tested_on']} with valid evidence. Next test due by {due.isoformat()}.")
        states[control["id"]] = {
            **dict(control),
            "health": health,
            "why": " ".join(reasons),
            "last_test": dict(test) if test else None,
            "test_due": due.isoformat() if due else "",
            "current_evidence": current.get(control["id"], 0),
        }
    return states


def requirement_support(healths: list[str]) -> str:
    applicable = [h for h in healths if h != "not_applicable"]
    if not healths:
        return "gap"
    if not applicable:
        return "excluded"
    return "supported" if all(h == "effective" for h in applicable) else "partial"


def framework_view(db, framework_id: int, states: dict | None = None) -> list[dict]:
    states = states if states is not None else control_states(db)
    linked: dict[int, list] = {}
    for row in db.execute("SELECT * FROM control_requirements"):
        if row["control_id"] in states:
            linked.setdefault(row["requirement_id"], []).append(states[row["control_id"]])
    out = []
    for req in db.execute("SELECT * FROM requirements WHERE framework_id = ? ORDER BY id", (framework_id,)):
        controls = sorted(linked.get(req["id"], []), key=lambda c: c["ref"])
        out.append({**dict(req), "controls": controls, "support": requirement_support([c["health"] for c in controls])})
    return out


def framework_summary(requirements: list[dict]) -> dict:
    counts = {key: sum(r["support"] == key for r in requirements) for key in SUPPORT}
    scope = len(requirements) - counts["excluded"]
    return {**counts, "total": len(requirements), "scope": scope, "percent": round(100 * counts["supported"] / scope) if scope else 0}


# Attention list -----------------------------------------------------------


def attention(db, states: dict | None = None, on: date | None = None) -> list[dict]:
    """Everything that needs a person, most pressing first."""
    on = on or today()
    iso, soon = on.isoformat(), (on + timedelta(days=30)).isoformat()
    states = states if states is not None else control_states(db, on)
    appetite = int(setting(db, "appetite", "9"))
    items = []

    def add(rank, kind, row, text, when=""):
        items.append({"rank": rank, "kind": kind, "id": row["id"], "ref": row["ref"], "title": row["title"], "text": text, "when": when, "owner": (row["owner"] or "No owner") if "owner" in row.keys() else ""})

    for c in states.values():
        if c["health"] == "failing":
            add(1, "controls", c, "Latest test failed", c["last_test"]["tested_on"])
        elif c["health"] == "stale":
            add(4, "controls", c, "Needs a test" if not c["last_test"] or c["test_due"] < iso else "Needs valid evidence", c["test_due"])
    for f in db.execute("SELECT * FROM findings WHERE archived = 0 AND status != 'closed' AND due_on < ?", (iso,)):
        add(2, "findings", f, "Past its due date", f["due_on"])
    for r in db.execute(
        "SELECT * FROM risks WHERE archived = 0 AND status = 'open' AND residual_likelihood * residual_impact > ?", (appetite,)
    ):
        add(3, "risks", r, "Above risk appetite", r["review_on"])
    for kind, text in (("risks", "Risk review is due"), ("policies", "Policy review is due"), ("vendors", "Vendor review is due")):
        closed = {"risks": "closed", "policies": "retired", "vendors": "ended"}[kind]
        for row in db.execute(f"SELECT * FROM {kind} WHERE archived = 0 AND status != ? AND review_on <= ?", (closed, iso)):
            add(5, kind, row, text, row["review_on"])
    for e in db.execute(
        "SELECT * FROM evidence WHERE archived = 0 AND valid_until >= ? AND valid_until <= ? "
        "AND EXISTS (SELECT 1 FROM evidence_controls WHERE evidence_id = evidence.id)", (iso, soon)
    ):
        add(6, "evidence", e, "Evidence expires soon", e["valid_until"])
    return sorted(items, key=lambda i: (i["rank"], i["when"] or "9999", i["ref"]))


# Tests, evidence, findings ------------------------------------------------


def record_test(db, control_id: int, tested_on: str, result: str, tester: str, notes: str, evidence_id: int | None, actor: str) -> None:
    if tested_on > today().isoformat():
        raise RuleError("The test date can't be in the future.")
    if result not in ("pass", "fail"):
        raise RuleError("Choose pass or fail.")
    if not notes.strip():
        raise RuleError("Say what was tested and what you saw.")
    if evidence_id and not db.execute(
        "SELECT 1 FROM evidence_controls WHERE evidence_id = ? AND control_id = ?", (evidence_id, control_id)
    ).fetchone():
        raise RuleError("That evidence isn't linked to this control.")
    ref = db.execute("SELECT ref FROM controls WHERE id = ?", (control_id,)).fetchone()["ref"]
    db.execute(
        "INSERT INTO tests (control_id, tested_on, result, tester, notes, evidence_id) VALUES (?,?,?,?,?,?)",
        (control_id, tested_on, result, tester, notes.strip(), evidence_id),
    )
    log(db, actor, f"recorded a {result}ed test", ref, f"Tested on {tested_on}")


def check_evidence_dates(collected_on: str, valid_until: str) -> None:
    if collected_on > today().isoformat():
        raise RuleError("The collection date can't be in the future.")
    if valid_until < collected_on:
        raise RuleError("The valid-until date is before the collection date.")


def store_evidence(db, files: Path, *, title, description, source, data: bytes | None, filename, link, collected_on, valid_until, control_ids, actor) -> int:
    check_evidence_dates(collected_on, valid_until)
    if data is None and not link:
        raise RuleError("Add a file or a link.")
    stored = digest = ""
    if data is not None:
        digest = hashlib.sha256(data).hexdigest()
        stored = uuid.uuid4().hex
        (files / stored).write_bytes(data)
    ref = next_ref(db, "evidence")
    evidence_id = db.execute(
        "INSERT INTO evidence (ref, title, description, source, link, filename, stored, sha256, size, collected_on, valid_until, added_by) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (ref, title, description, source, link, filename if stored else "", stored, digest, len(data or b""), collected_on, valid_until, actor),
    ).lastrowid
    db.executemany("INSERT INTO evidence_controls VALUES (?, ?)", [(evidence_id, c) for c in control_ids])
    log(db, actor, "added evidence", ref, f"SHA-256 {digest}" if digest else f"Link {link}")
    return evidence_id


def evidence_intact(files: Path, row) -> bool | None:
    """True or False for a stored file, None for a link."""
    if not row["stored"]:
        return None
    path = files / row["stored"]
    return path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == row["sha256"]


def check_closure(db, control_id: int | None, note: str) -> None:
    """A finding on a control closes only after the control passes again."""
    if not note.strip():
        raise RuleError("Say how the problem was fixed before you close this finding.")
    if control_id:
        test = db.execute(
            "SELECT result FROM tests WHERE control_id = ? ORDER BY tested_on DESC, id DESC LIMIT 1", (control_id,)
        ).fetchone()
        if not test or test["result"] != "pass":
            raise RuleError("The linked control needs a passing test first. Record the retest on the control, then close this finding.")


def preview_check(control, csv_bytes: bytes, csv_name: str) -> dict:
    """Run a check and keep nothing: no evidence, test or finding."""
    return {**engine.run_check(control["engine_check"], csv_bytes, csv_name, today()), "saved": False}


def run_automated_check(db, files: Path, control, csv_bytes: bytes, csv_name: str, actor: str) -> dict:
    """Run a check, keep the sealed result, record the test and open a finding on failure."""
    on = today()
    record = engine.run_check(control["engine_check"], csv_bytes, csv_name, on)
    if record["outcome"] == "not_applicable":
        raise RuleError("No account in the file is in scope for this control, so there is nothing to test.")
    label = record["check_label"]
    evidence_id = store_evidence(
        db, files, title=f"Automated check: {label}", description=f"Result of the automated check run on {csv_name}.",
        source="check", data=engine.to_json(record), filename=f"{control['ref']}-{on.isoformat()}.json", link="",
        collected_on=on.isoformat(), valid_until=(on + timedelta(days=control["test_every_days"])).isoformat(),
        control_ids=[control["id"]], actor=actor,
    )
    counts = record["counts"]
    notes = f"Automated check. {counts['PASS']} passed, {counts['FAIL']} failed, {counts['APPROVED_EXCEPTION']} with an approved exception, {counts['NOT_APPLICABLE']} out of scope."
    record_test(db, control["id"], on.isoformat(), record["outcome"], "Automated check", notes, evidence_id, actor)
    finding = db.execute(
        "SELECT * FROM findings WHERE control_id = ? AND source = 'check' AND status != 'closed' AND archived = 0", (control["id"],)
    ).fetchone()
    if record["outcome"] == "fail":
        failed = [f"{r['account_id']} ({r['username']}): {r['reason']}" for r in record["results"] if r["outcome"] == "FAIL"]
        description = f"Automated check on {on.isoformat()} found {len(failed)} failing account(s):\n" + "\n".join(failed)
        if finding:
            db.execute("UPDATE findings SET description = ? WHERE id = ?", (description, finding["id"]))
            log(db, actor, "updated finding from a check", finding["ref"], f"{len(failed)} failing")
            ref = finding["ref"]
        else:
            ref = next_ref(db, "findings")
            db.execute(
                "INSERT INTO findings (ref, title, description, severity, owner, opened_on, due_on, control_id, source) VALUES (?,?,?,?,?,?,?,?,'check')",
                (ref, f"{control['title']}: accounts failed the check", description, "high", control["owner"], on.isoformat(),
                 (on + timedelta(days=DUE_DAYS["high"])).isoformat(), control["id"]),
            )
            log(db, actor, "opened finding from a check", ref, f"{len(failed)} failing")
    else:
        ref = finding["ref"] if finding else ""
    return {**record, "saved": True, "evidence_id": evidence_id, "finding": ref}


# Loading libraries --------------------------------------------------------


def add_framework(db, payload: dict, actor: str) -> int:
    if db.execute("SELECT 1 FROM frameworks WHERE key = ?", (payload["key"],)).fetchone():
        raise RuleError(f"{payload['name']} is already loaded.")
    framework_id = db.execute(
        "INSERT INTO frameworks (key, name, version, source) VALUES (?,?,?,?)",
        (payload["key"], payload["name"], payload.get("version", ""), payload.get("source", "")),
    ).lastrowid
    db.executemany(
        "INSERT INTO requirements (framework_id, ref, grp, title, text) VALUES (?,?,?,?,?)",
        [(framework_id, r["ref"], r.get("group", ""), r["title"], r.get("text", "")) for r in payload["requirements"]],
    )
    log(db, actor, "added framework", payload["name"], f"{len(payload['requirements'])} requirements")
    return framework_id


def framework_from_csv(name: str, version: str, data: bytes) -> dict:
    try:
        reader = csv.DictReader(io.StringIO(data.decode("utf-8-sig")))
    except UnicodeDecodeError as error:
        raise RuleError("The file is not a UTF-8 CSV. Save it as CSV UTF-8 and try again.") from error
    headers = {(h or "").strip().lower() for h in reader.fieldnames or []}
    if not {"ref", "title"} <= headers:
        raise RuleError("The CSV needs a header row with at least the columns ref and title.")
    rows, seen = [], set()
    for line, raw in enumerate(reader, start=2):
        row = {(k or "").strip().lower(): v.strip() if isinstance(v, str) else "" for k, v in raw.items()}
        if not any(row.values()):
            continue
        if not row.get("ref") or not row.get("title"):
            raise RuleError(f"Row {line} needs both a ref and a title.")
        if row["ref"] in seen:
            raise RuleError(f"Row {line}: {row['ref']} appears more than once.")
        seen.add(row["ref"])
        rows.append({"ref": row["ref"], "title": row["title"], "text": row.get("text", ""), "group": row.get("group", "")})
    if not rows:
        raise RuleError("The CSV has no requirement rows.")
    key = re.sub(r"[^a-z0-9]+", "-", f"{name} {version}".lower()).strip("-")
    if not key:
        raise RuleError("Give the framework a name.")
    return {"key": key, "name": name, "version": version, "source": "Imported CSV", "requirements": rows}


def load_starter(db, actor: str) -> None:
    """Load the two NIST catalogs and the starter control library."""
    ids = {}
    for short, name in (("csf", "nist-csf-2.0.json"), ("sp", "nist-800-53-moderate.json")):
        payload = json.loads((DATA / name).read_text(encoding="utf-8"))
        framework = db.execute("SELECT id FROM frameworks WHERE key = ?", (payload["key"],)).fetchone()
        ids[short] = framework["id"] if framework else add_framework(db, payload, actor)
    added = 0
    for item in yaml.safe_load((DATA / "starter-controls.yaml").read_text(encoding="utf-8")):
        if db.execute("SELECT 1 FROM controls WHERE ref = ?", (item["ref"],)).fetchone():
            continue
        control_id = db.execute(
            "INSERT INTO controls (ref, title, description, category, test_every_days, engine_check) VALUES (?,?,?,?,?,?)",
            (item["ref"], item["title"], item["description"], item["category"], item["days"], item.get("check", "")),
        ).lastrowid
        added += 1
        for short, framework_id in ids.items():
            for ref in item[short]:
                req = db.execute("SELECT id FROM requirements WHERE framework_id = ? AND ref = ?", (framework_id, ref)).fetchone()
                if not req:
                    raise RuleError(f"Starter control {item['ref']} maps to unknown requirement {ref}.")
                db.execute("INSERT INTO control_requirements VALUES (?, ?)", (control_id, req["id"]))
    set_setting(db, "starter", "loaded")
    log(db, actor, "loaded the starter library", "", f"{added} controls")


# Taking data out ----------------------------------------------------------


def export_tree(db) -> dict[str, list | dict]:
    """Everything except files, users and sessions, with links as readable references."""
    def rows(sql, *args):
        return [dict(r) for r in db.execute(sql, args)]

    def links(table, own):
        out: dict[int, list] = {}
        for r in db.execute(f"SELECT {own} AS own, c.ref FROM {table} JOIN controls c ON c.id = control_id ORDER BY c.ref"):
            out.setdefault(r["own"], []).append(r["ref"])
        return out

    tree: dict = {"settings": {"organization": setting(db, "organization"), "appetite": int(setting(db, "appetite", "9"))}}
    controls = rows("SELECT * FROM controls ORDER BY ref")
    mapped: dict[int, list] = {}
    for r in db.execute(
        "SELECT control_id, f.key, r.ref FROM control_requirements JOIN requirements r ON r.id = requirement_id "
        "JOIN frameworks f ON f.id = framework_id ORDER BY f.key, r.id"
    ):
        mapped.setdefault(r["control_id"], []).append(f"{r['key']}:{r['ref']}")
    refs = {c["id"]: c["ref"] for c in controls}
    tests = rows("SELECT t.*, e.ref AS evidence FROM tests t LEFT JOIN evidence e ON e.id = evidence_id ORDER BY tested_on, t.id")
    for c in controls:
        c["requirements"] = mapped.get(c["id"], [])
        c["tests"] = [{k: t[k] for k in ("tested_on", "result", "tester", "notes", "evidence")} for t in tests if t["control_id"] == c["id"]]
    tree["controls"] = controls
    for kind, table, own in (("evidence", "evidence_controls", "evidence_id"), ("risks", "risk_controls", "risk_id"), ("policies", "policy_controls", "policy_id")):
        items, linked = rows(f"SELECT * FROM {kind} ORDER BY ref"), links(table, own)
        for item in items:
            item["controls"] = linked.get(item["id"], [])
        tree[kind] = items
    tree["findings"] = rows("SELECT * FROM findings ORDER BY ref")
    for f in tree["findings"]:
        f["control"] = refs.get(f.pop("control_id"), "")
    tree["vendors"] = rows("SELECT * FROM vendors ORDER BY ref")
    for kind in ("controls", "evidence", "risks", "policies", "findings", "vendors"):
        for item in tree[kind]:
            item.pop("id")
            item.pop("stored", None)
    return tree
