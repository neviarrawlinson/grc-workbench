"""A made-up organization, so the app can be explored before real data goes in."""

import io
import csv
from datetime import timedelta

from . import auth, core
from .db import log, set_setting, transaction
from .engine.csv_import import TEMPLATE_COLUMNS

OWNERS = {
    "Governance": "Dana Whitlock", "Risk": "Dana Whitlock", "Access": "Marcus Bell", "Assets": "Priya Nair",
    "Data protection": "Priya Nair", "Operations": "Owen Castillo", "Monitoring": "Owen Castillo",
    "Incident response": "Owen Castillo", "Resilience": "Owen Castillo", "People": "Lena Ortiz",
    "Third parties": "Dana Whitlock", "Physical": "Lena Ortiz", "Development": "Priya Nair",
}
# ref: (days since the last test, days of evidence left)
PROVEN = {
    "GOV-01": (60, 300), "GOV-02": (40, 320), "RSK-01": (75, 280), "RSK-02": (30, 150), "IAM-01": (20, 70), "AST-01": (35, 22),
    "DAT-01": (50, 130), "OPS-01": (12, 78), "OPS-03": (9, 21), "OPS-04": (30, 60), "MON-01": (25, 65), "INC-01": (90, 270),
    "PPL-01": (100, 260), "TPR-01": (45, 135), "PHY-01": (70, 110), "OPS-05": (66, 114),
}
STALE = {"DAT-02": 120, "BCP-01": 410, "MON-02": 47}


def accounts_csv(on, fixed: bool = False) -> bytes:
    """The clinic's account list, as first found or after its two problems are fixed."""
    recent, old, expiry = ((on - timedelta(days=25)).isoformat(), (on - timedelta(days=130)).isoformat(), (on + timedelta(days=90)).isoformat())
    rows = [
        ("USR-001", "admin@example.test", "yes", "yes", "no", "no", "yes", recent) + ("",) * 7,
        ("USR-002", "remote.nurse@example.test", "yes", "no", "yes", "yes", "yes", recent) + ("",) * 7,
        ("USR-003", "billing@example.test", "yes", "no", "no", "yes", "yes", recent) + ("",) * 7,
        ("USR-004", "legacy.admin@example.test", "yes", "yes", "no", "no", "yes" if fixed else "no", recent if fixed else old) + ("",) * 7,
        ("USR-005", "front.desk@example.test", "yes", "no", "no", "no", "yes" if fixed else "no", recent) + ("",) * 7,
        ("SVC-001", "backup.service@example.test", "yes", "yes", "no", "no", "no", recent, "ACP-001-03", "EXC-001", "approved", "yes", "yes", "yes", expiry),
    ]
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(TEMPLATE_COLUMNS)
    writer.writerows(rows)
    return out.getvalue().encode()


def build(store) -> None:
    db = store.connect()
    on = core.today()
    day = lambda n: (on + timedelta(days=n)).isoformat()  # noqa: E731
    try:
        if db.execute("SELECT 1 FROM users").fetchone():
            return
        with transaction(db):
            auth.create_user(db, "demo", "Dana Whitlock", "admin", "demo-workbench")
            set_setting(db, "organization", "Juniper Ridge Clinics")
            set_setting(db, "appetite", "9")
            log(db, "demo", "set up the workspace")
            core.load_starter(db, "demo")
            ids = {c["ref"]: c["id"] for c in db.execute("SELECT id, ref FROM controls")}
            for control in db.execute("SELECT * FROM controls").fetchall():
                ref = control["ref"]
                status = "in_place" if ref in PROVEN or ref in STALE or control["engine_check"] else "in_progress"
                if ref in ("AST-03", "INC-02"):
                    status = "not_started"
                reason = ""
                if ref == "DEV-01":
                    status, reason = "not_applicable", "Juniper Ridge buys all of its software and develops none."
                db.execute("UPDATE controls SET status = ?, status_reason = ?, owner = ? WHERE id = ?", (status, reason, OWNERS[control["category"]], control["id"]))
                if ref in PROVEN or ref in STALE:
                    ago, left = PROVEN.get(ref, (STALE.get(ref), -10))
                    note = f"Sample evidence for {ref} {control['title']}.\nMade up for the demo.\n".encode()
                    evidence = core.store_evidence(
                        db, store.files, title=f"{control['title']}: review record", description="Made-up sample record.", source="upload",
                        data=note, filename=f"{ref.lower()}-review.txt", link="", collected_on=day(-ago), valid_until=day(left), control_ids=[control["id"]], actor="demo",
                    )
                    core.record_test(db, control["id"], day(-ago), "pass", control["owner"] or OWNERS[control["category"]], "Inspected the review record and sampled five items. All five met the control.", evidence, "demo")
            for ref in ("IAM-02", "IAM-03"):
                control = db.execute("SELECT * FROM controls WHERE ref = ?", (ref,)).fetchone()
                core.run_automated_check(db, store.files, control, accounts_csv(on), "identity-export.csv", "demo")

            def add(kind, controls=(), link=None, **values):
                ref = core.next_ref(db, kind)
                row = {"ref": ref, **values}
                record = db.execute(f"INSERT INTO {kind} ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})", tuple(row.values())).lastrowid
                for c in controls:
                    db.execute(f"INSERT INTO {link} VALUES (?, ?)", (record, ids[c]))
                log(db, "demo", f"added {kind[:-1] if kind != 'policies' else 'policy'}", ref, values["title"])

            risk = lambda t, d, c, o, s, tr, p, rv, ctl: add("risks", ctl, "risk_controls", title=t, description=d, category=c, owner=o, likelihood=s[0], impact=s[1], residual_likelihood=s[2], residual_impact=s[3], treatment=tr, treatment_plan=p, review_on=day(rv))  # noqa: E731
            risk("Ransomware stops clinic operations", "Phishing or an unpatched system lets an attacker encrypt patient scheduling and records, which halts appointments.", "Security", "Owen Castillo", (4, 5, 3, 4), "mitigate", "Prove restores each quarter and finish endpoint coverage.", 30, ["DAT-02", "OPS-03", "OPS-04", "PPL-01"])
            risk("Former staff keep access to patient records", "Access isn't removed when someone leaves, so records can be viewed without a need to know.", "Access", "Marcus Bell", (4, 4, 2, 4), "mitigate", "Quarterly access reviews and same-day removal.", 45, ["IAM-01", "IAM-03"])
            risk("Billing supplier has a data breach", "The billing supplier is compromised and patient billing data is exposed.", "Third party", "Dana Whitlock", (3, 5, 3, 4), "transfer", "Contract carries notice and liability terms. Insurance reviewed yearly.", -4, ["TPR-01", "TPR-02"])
            risk("Regional power loss closes two clinics", "A long outage takes down local systems at two sites.", "Resilience", "Owen Castillo", (2, 4, 2, 3), "accept", "Clinics can run on paper for a day, and generators cover the vaccine fridges.", 120, ["BCP-01"])
            risk("Laptop with patient data is lost", "An unencrypted device is lost or stolen outside a clinic.", "Security", "Priya Nair", (3, 4, 2, 2), "mitigate", "Full-disk encryption is on for all laptops.", 80, ["DAT-01", "AST-01"])
            add("findings", title="Restore test for patient records is overdue", description="The last restore test was more than 90 days ago, so recovery time is unproven.", severity="high", owner="Owen Castillo", opened_on=day(-40), due_on=day(-6), status="in_progress", control_id=ids["DAT-02"])
            add("findings", title="Two suppliers have no breach notice term", description="Contracts with two medium suppliers don't set a deadline for telling the clinic about an incident.", severity="medium", owner="Dana Whitlock", opened_on=day(-15), due_on=day(45), control_id=ids["TPR-02"])
            policy = lambda t, o, v, s, a, r, ctl: add("policies", ctl, "policy_controls", title=t, description="", owner=o, version=v, status=s, approved_by="Risk committee" if a else "", approved_on=day(a) if a else "", review_on=day(r))  # noqa: E731
            policy("Information security policy", "Dana Whitlock", "3.0", "approved", -120, 245, ["GOV-01", "GOV-02"])
            policy("Access control policy", "Marcus Bell", "2.1", "approved", -372, -7, ["IAM-01", "IAM-02", "IAM-03", "IAM-04"])
            policy("Acceptable use of AI", "Dana Whitlock", "0.4", "draft", 0, 60, ["AST-02"])
            vendor = lambda t, d, tier, data, s, last, r: add("vendors", title=t, description=d, tier=tier, data_shared=data, owner="Dana Whitlock", status=s, last_review=day(last) if last else "", review_on=day(r))  # noqa: E731
            vendor("Fernhollow Billing (fictional)", "Patient billing and claims", "critical", "Patient billing data", "conditional", -200, -12)
            vendor("Stonebridge Cloud (fictional)", "Hosting for scheduling and records", "critical", "Patient records", "approved", -90, 90)
            vendor("Tidewater Shredding (fictional)", "Document destruction", "low", "Paper records", "approved", -300, 65)
    finally:
        db.close()
