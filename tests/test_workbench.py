import json
import re
from datetime import date, timedelta

import pytest
import yaml
from fastapi.testclient import TestClient

from workbench import auth, core, engine
from workbench.__main__ import backup, export, verify
from workbench.app import create_app
from workbench.db import transaction, verify_log
from workbench.demo import accounts_csv, build
from workbench.mcp_server import tools

PASSWORD = "a-long-test-password"


@pytest.fixture(autouse=True)
def clear_throttle():
    auth._attempts.clear()


@pytest.fixture
def app(tmp_path):
    return create_app(tmp_path / "data")


@pytest.fixture
def client(app):
    c = TestClient(app)
    r = c.post("/setup", data={"organization": "Test Org", "name": "Ada", "username": "ada", "password": PASSWORD, "starter": "1"})
    assert r.status_code == 200 and "Overview" in r.text
    return c


@pytest.fixture
def db(app):
    connection = app.state.store.connect()
    yield connection
    connection.close()


def token(c):
    return re.search(r'name="csrf" value="([^"]+)"', c.get("/settings").text).group(1)


def post(c, url, files=None, **data):
    return c.post(url, data={"csrf": token(c), **data}, files=files)


def control(db, ref):
    return db.execute("SELECT * FROM controls WHERE ref = ?", (ref,)).fetchone()


def ready(db, ref):
    db.execute("UPDATE controls SET status = 'in_place' WHERE ref = ?", (ref,))
    return control(db, ref)["id"]


def health(db, ref):
    return next(s["health"] for s in core.control_states(db).values() if s["ref"] == ref)


def day(n):
    return (date.today() + timedelta(days=n)).isoformat()


# Content


def test_starter_library_is_complete(client, db):
    assert db.execute("SELECT COUNT(*) FROM requirements r JOIN frameworks f ON f.id = framework_id WHERE f.key = 'nist-csf'").fetchone()[0] == 106
    assert db.execute("SELECT COUNT(*) FROM requirements r JOIN frameworks f ON f.id = framework_id WHERE f.key = 'nist-800-53-moderate'").fetchone()[0] == 287
    assert db.execute("SELECT COUNT(*) FROM controls").fetchone()[0] == 35
    assert not db.execute("SELECT 1 FROM controls WHERE status != 'not_started'").fetchone(), "nothing counts until someone says it is in place"
    assert not db.execute("SELECT 1 FROM controls WHERE id NOT IN (SELECT control_id FROM control_requirements)").fetchone()


def test_starter_file_has_no_stray_keys():
    """An unquoted comma in a title would silently cut the title short."""
    allowed = {"ref", "category", "title", "days", "check", "csf", "sp", "description"}
    items = yaml.safe_load((core.DATA / "starter-controls.yaml").read_text(encoding="utf-8"))
    assert len({item["ref"] for item in items}) == len(items)
    for item in items:
        assert set(item) <= allowed, item["ref"]


# Health rules


def test_control_needs_status_test_and_evidence(client, db, app):
    assert health(db, "OPS-01") == "not_ready"
    cid = ready(db, "OPS-01")
    assert health(db, "OPS-01") == "stale"
    post(client, f"/controls/{cid}/tests", tested_on=day(0), result="pass", notes="Sampled five changes.")
    assert health(db, "OPS-01") == "stale", "a pass without evidence is not enough"
    post(client, "/evidence/new", files={"file": ("a.txt", b"proof")}, title="Proof", collected_on=day(0), valid_until=day(5), controls=str(cid))
    assert health(db, "OPS-01") == "effective"
    states = core.control_states(db, date.today() + timedelta(days=6))
    assert states[cid]["health"] == "stale", "evidence expires"
    post(client, f"/controls/{cid}/tests", tested_on=day(0), result="fail", notes="Two had no approval.")
    assert health(db, "OPS-01") == "failing"


def test_old_test_goes_stale(client, db):
    cid = ready(db, "OPS-01")
    db.execute("INSERT INTO tests (control_id, tested_on, result, tester) VALUES (?, ?, 'pass', 'x')", (cid, day(-90)))
    db.execute("INSERT INTO evidence (ref, title, collected_on, valid_until, link) VALUES ('EVD-001','e',?,?,'https://x.test')", (day(-90), day(9)))
    db.execute("INSERT INTO evidence_controls VALUES (1, ?)", (cid,))
    assert health(db, "OPS-01") == "effective"
    assert core.control_states(db, date.today() + timedelta(days=1))[cid]["health"] == "stale"


@pytest.mark.parametrize("healths,expected", [
    ([], "gap"), (["effective"], "supported"), (["effective", "failing"], "partial"),
    (["not_applicable"], "excluded"), (["effective", "not_applicable"], "supported"), (["stale"], "partial"),
])
def test_requirement_support(healths, expected):
    assert core.requirement_support(healths) == expected


@pytest.mark.parametrize("score,level", [(1, "low"), (4, "low"), (5, "medium"), (9, "medium"), (10, "high"), (12, "high"), (15, "critical"), (25, "critical")])
def test_risk_levels(score, level):
    assert core.score_level(score) == level


# Automated checks


def real_looking():
    """The demo's accounts under a domain that isn't reserved for examples."""
    return accounts_csv(date.today()).replace(b"@example.test", b"@harbor.internal")


def test_failed_check_opens_one_finding_and_retest_allows_closure(client, db):
    cid = ready(db, "IAM-02")
    r = post(client, "/checks", files={"file": ("a.csv", real_looking())}, control_id=cid)
    assert r.status_code == 200 and "legacy.admin@harbor.internal" in r.text
    post(client, "/checks", files={"file": ("a.csv", real_looking())}, control_id=cid)
    findings = db.execute("SELECT * FROM findings").fetchall()
    assert len(findings) == 1 and "USR-004" in findings[0]["description"]
    assert health(db, "IAM-02") == "failing"
    f = findings[0]
    close = dict(title=f["title"], description=f["description"], severity="high", owner="Ada", control_id=cid, opened_on=f["opened_on"], due_on=f["due_on"], status="closed", closure_note="MFA enrolled.")
    r = post(client, f"/findings/{f['id']}/edit", **close)
    assert r.status_code == 400 and "needs a passing test first" in r.text
    fixed = real_looking().replace(b"legacy.admin@harbor.internal,yes,yes,no,no,no", b"legacy.admin@harbor.internal,yes,yes,no,no,yes")
    fixed = fixed.replace(b"front.desk@harbor.internal,yes,no,no,no,no", b"front.desk@harbor.internal,yes,no,no,no,yes")
    post(client, "/checks", files={"file": ("b.csv", fixed)}, control_id=cid)
    assert health(db, "IAM-02") == "effective"
    assert post(client, f"/findings/{f['id']}/edit", **close).status_code == 200
    assert db.execute("SELECT status, closed_on FROM findings").fetchone()["closed_on"] == day(0)


def test_check_evidence_is_sealed_and_omits_nothing(client, db, app):
    cid = ready(db, "IAM-02")
    data = real_looking()
    post(client, "/checks", files={"file": ("a.csv", data)}, control_id=cid)
    row = db.execute("SELECT * FROM evidence").fetchone()
    record = json.loads(client.get(f"/evidence/{row['id']}/file").content)
    assert record["counts"] == {"PASS": 3, "FAIL": 2, "APPROVED_EXCEPTION": 1, "NOT_APPLICABLE": 0}
    assert record["source"]["accounts_sha256"] == engine._sha256(data)
    assert len(record["results"]) == 6


def test_multifactor_covers_every_active_account():
    data = b"account_id,username,active,mfa_enabled\n1,a,yes,no\n2,b,yes,yes\n3,c,no,no\n"
    record = engine.run_check("mfa_enabled", data, "a.csv", date.today())
    assert [r["outcome"] for r in record["results"]] == ["FAIL", "PASS", "NOT_APPLICABLE"]


def test_bad_csv_changes_nothing(client, db):
    cid = ready(db, "IAM-02")
    for bad in (b"account_id,username\n1,a\n", b"\xff\xfe\x00bad", real_looking().replace(b",yes,yes,no,no,yes,", b",yes,maybe,no,no,yes,")):
        assert post(client, "/checks", files={"file": ("a.csv", bad)}, control_id=cid).status_code == 400
    assert db.execute("SELECT (SELECT COUNT(*) FROM tests) + (SELECT COUNT(*) FROM evidence) + (SELECT COUNT(*) FROM findings)").fetchone()[0] == 0


def saved_rows(db):
    return db.execute("SELECT (SELECT COUNT(*) FROM tests) + (SELECT COUNT(*) FROM evidence) + (SELECT COUNT(*) FROM findings)").fetchone()[0]


@pytest.mark.parametrize("ref,failing", [("IAM-02", "front.desk@example.test"), ("IAM-03", "old.reviewer@example.test")])
def test_example_file_can_be_tried_but_never_recorded(client, db, ref, failing):
    example = client.get("/checks/template.csv?examples=1").content
    cid = control(db, ref)["id"]
    r = post(client, "/checks", files={"file": ("e.csv", example)}, control_id=cid, action="preview")
    assert r.status_code == 200 and "nothing was saved" in r.text and "1 failed" in r.text and failing in r.text
    ready(db, ref)
    r = post(client, "/checks", files={"file": ("e.csv", example)}, control_id=cid, action="record")
    assert r.status_code == 400 and "made-up accounts" in r.text
    assert saved_rows(db) == 0


def test_blank_template_filled_in_feeds_both_checks(client, db):
    header = client.get("/checks/template.csv").content
    assert header.count(b"\n") == 1
    filled = header + f"1,ada@harbor.internal,,yes,{day(-5)},,,,,,,\n".encode()
    for ref in ("IAM-02", "IAM-03"):
        assert post(client, "/checks", files={"file": ("l.csv", filled)}, control_id=ready(db, ref), action="record").status_code == 200
        assert health(db, ref) == "effective"


# Integrity


def test_tampering_is_detected(client, db, app, capsys):
    store = app.state.store
    post(client, "/evidence/new", files={"file": ("a.txt", b"proof")}, title="Proof", collected_on=day(0), valid_until=day(5))
    assert verify(store) == 0
    row = db.execute("SELECT * FROM evidence").fetchone()
    (store.files / row["stored"]).write_bytes(b"altered")
    assert "no longer matches" in client.get(f"/evidence/{row['id']}").text
    assert verify(store) == 1
    assert verify_log(db) is None
    db.execute("UPDATE activity SET actor = 'someone' WHERE id = 2")
    assert verify_log(db) == 2
    db.execute("DELETE FROM activity WHERE id = 2")
    assert verify_log(db) == 3
    assert "The chain breaks at entry 3" in client.get("/activity").text


def test_failed_save_rolls_back(client, db):
    before = db.execute("SELECT COUNT(*) FROM activity").fetchone()[0]
    with pytest.raises(RuntimeError), transaction(db):
        core.set_setting(db, "organization", "Changed")
        raise RuntimeError
    assert db.execute("SELECT value FROM settings WHERE key = 'organization'").fetchone()[0] == "Test Org"
    assert db.execute("SELECT COUNT(*) FROM activity").fetchone()[0] == before


# Access


def test_pages_need_sign_in(client, app):
    stranger = TestClient(app, follow_redirects=False)
    for url in ("/", "/controls", "/controls/1", "/evidence/1/file", "/risks/export.csv", "/activity", "/settings", "/checks/template.csv"):
        r = stranger.get(url)
        assert r.status_code == 303 and r.headers["location"] == "/login", url
    assert stranger.post("/risks/new", data={}).status_code == 303
    assert stranger.get("/setup").headers["location"] == "/login"
    assert stranger.post("/setup", data={"organization": "x", "name": "x", "username": "evil", "password": PASSWORD}).headers["location"] == "/login"


def test_roles(client, app, db):
    post(client, "/settings/user", username="aud", name="Aud", role="auditor", password=PASSWORD)
    post(client, "/settings/user", username="con", name="Con", role="contributor", password=PASSWORD)
    aud, con = TestClient(app), TestClient(app)
    for c, name in ((aud, "aud"), (con, "con")):
        assert "Overview" in c.post("/login", data={"username": name, "password": PASSWORD}).text
    assert aud.get("/controls/1").status_code == 200 and "Edit</a>" not in aud.get("/controls/1").text
    assert aud.get("/risks/new").status_code == 403
    for url in ("/risks/new", "/controls/1/edit", "/controls/1/archive", "/controls/1/tests", "/mappings/add", "/checks", "/settings/workspace"):
        assert post(aud, url).status_code == 403, url
    assert post(con, "/settings/user", username="x", name="x", role="admin", password=PASSWORD).status_code == 403
    assert post(con, "/controls/1/archive").status_code == 200
    uid = db.execute("SELECT id FROM users WHERE username = 'con'").fetchone()["id"]
    post(client, "/settings/toggle-user", user_id=uid)
    assert "Username" in con.get("/").text, "turning a user off ends their session"


def test_csrf_is_required(client, db):
    assert client.post("/controls/1/archive", data={}).status_code == 403
    assert client.post("/controls/1/archive", data={"csrf": "wrong"}).status_code == 403
    assert db.execute("SELECT archived FROM controls WHERE id = 1").fetchone()[0] == 0


def test_sign_in_throttle(client, app):
    c = TestClient(app)
    for _ in range(5):
        assert c.post("/login", data={"username": "ada", "password": "nope"}).status_code == 401
    assert c.post("/login", data={"username": "ada", "password": PASSWORD}).status_code == 429


def test_unknown_host_is_refused(app):
    assert TestClient(app, base_url="http://attacker.example").get("/login").status_code == 400


# Records


def test_every_kind_can_be_added_edited_exported(client, db):
    base = {"title": "<script>alert(1)</script>", "description": "=HYPERLINK(1)", "owner": "Ada", "review_on": day(5)}
    extra = {
        "controls": {"ref": "NEW-01", "status": "in_place", "test_every_days": "30", "engine_check": ""},
        "risks": {"likelihood": 3, "impact": 4, "residual_likelihood": 2, "residual_impact": 2, "treatment": "mitigate", "status": "open", "controls": ["1", "2"]},
        "findings": {"severity": "low", "opened_on": day(0), "due_on": day(3), "status": "open"},
        "policies": {"version": "1", "status": "draft"},
        "vendors": {"tier": "low", "status": "in_review"},
        "evidence": {"link": "https://example.test/x", "collected_on": day(0), "valid_until": day(3)},
    }
    for kind, more in extra.items():
        r = post(client, f"/{kind}/new", **base, **more)
        assert r.status_code == 200, (kind, r.text[-900:])
        assert "<script>alert" not in r.text and "&lt;script&gt;" in r.text
        record_id = int(r.url.path.split("/")[-1])
        assert client.get(f"/{kind}/{record_id}/edit").status_code == 200
        r = post(client, f"/{kind}/{record_id}/edit", **{**base, **more, "title": "Renamed"})
        assert r.status_code == 200 and "Renamed" in r.text
        assert "'=HYPERLINK(1)" in client.get(f"/{kind}/export.csv").text
        assert client.get(f"/{kind}?q=renamed").status_code == 200
    assert db.execute("SELECT COUNT(*) FROM risk_controls").fetchone()[0] == 2


@pytest.mark.parametrize("kind,change,message", [
    ("risks", {"treatment": "accept"}, "reason for accepting"),
    ("risks", {"likelihood": "9"}, "Choose a value"),
    ("risks", {"review_on": "2026-02-31"}, "not a valid date"),
    ("risks", {"title": ""}, "Title is required"),
])
def test_bad_input_is_explained(client, db, kind, change, message):
    data = {"title": "T", "description": "D", "owner": "O", "review_on": day(1), "likelihood": 1, "impact": 1, "residual_likelihood": 1, "residual_impact": 1, "treatment": "mitigate", "status": "open", **change}
    r = post(client, f"/{kind}/new", **data)
    assert r.status_code == 400 and message in r.text
    assert db.execute("SELECT COUNT(*) FROM risks").fetchone()[0] == 0


def test_evidence_upload_limits(client, app):
    base = dict(title="E", collected_on=day(0), valid_until=day(1))
    assert "file type" in post(client, "/evidence/new", files={"file": ("x.html", b"<b>")}, **base).text
    assert "file or a link" in post(client, "/evidence/new", **base).text
    assert "must start with" in post(client, "/evidence/new", link="javascript:alert(1)", **base).text
    r = post(client, "/evidence/new", files={"file": ("../../evil.txt", b"x")}, **base)
    assert "evil.txt" in r.text and not (app.state.store.folder.parent / "evil.txt").exists()


def test_archived_control_stops_counting(client, db):
    req = db.execute("SELECT requirement_id FROM control_requirements WHERE control_id = ?", (control(db, "DEV-01")["id"],)).fetchone()[0]
    post(client, f"/controls/{control(db, 'DEV-01')['id']}/archive")
    row = next(r for r in core.framework_view(db, db.execute("SELECT framework_id FROM requirements WHERE id = ?", (req,)).fetchone()[0]) if r["id"] == req)
    assert row["support"] == "gap"


def test_framework_import(client, db):
    r = post(client, "/frameworks", files={"file": ("f.csv", "ref,title,group\nA.1,Première,G\nA.2,Second,G\n".encode())}, name="House rules", version="1")
    assert "Added 2 requirements" in r.text
    r = post(client, "/frameworks", files={"file": ("f.csv", b"ref,title\nA.1,x\nA.1,y\n")}, name="Dup", version="1")
    assert "more than once" in r.text and db.execute("SELECT COUNT(*) FROM frameworks").fetchone()[0] == 3
    fid = db.execute("SELECT id FROM frameworks WHERE name = 'House rules'").fetchone()[0]
    assert "Mapping added" in post(client, "/mappings/add", control_id=1, framework_id=fid, ref="a.1").text
    assert "no requirement" in post(client, "/mappings/add", control_id=1, framework_id=fid, ref="Z").text


# Demo, exports and Claude


def test_demo_every_page_opens(tmp_path):
    app = create_app(tmp_path / "demo", demo=True)
    build(app.state.store)
    c = TestClient(app)
    c.post("/login", data={"username": "demo", "password": "demo-workbench"})
    db = app.state.store.connect()
    urls = ["/", "/frameworks", "/checks", "/activity", "/settings", "/frameworks/1?show=gap", "/requirements/1"]
    for kind in ("controls", "evidence", "risks", "findings", "policies", "vendors"):
        urls += [f"/{kind}", f"/{kind}/new", *(f"/{kind}/{r[0]}" for r in db.execute(f"SELECT id FROM {kind}"))]
    for url in urls:
        assert c.get(url).status_code == 200, url
    assert verify_log(db) is None
    assert verify(app.state.store) == 0
    assert export(app.state.store, tmp_path / "out") == 0
    text = (tmp_path / "out" / "controls.yaml").read_text(encoding="utf-8")
    assert "nist-csf:PR.AA-03" in text
    assert backup(app.state.store, tmp_path / "b.zip") == 0
    exported = "".join(p.read_text(encoding="utf-8") for p in (tmp_path / "out").iterdir())
    stored = db.execute("SELECT password FROM users").fetchone()["password"]
    db.close()
    assert "demo-workbench" not in exported and stored not in exported and "password:" not in exported


def test_claude_tools_read_only(tmp_path):
    app = create_app(tmp_path / "demo")
    store = app.state.store
    build(store)
    before = store.path.read_bytes()
    summary, requirements, records, record, skills = tools(store)
    s = summary()
    assert s["control_health"]["failing"] == 2 and s["needs_attention"][0]["ref"] in ("IAM-02", "IAM-03")
    assert len(requirements("nist-csf", "gap")) == next(f["gap"] for f in s["frameworks"] if f["key"] == "nist-csf")
    assert {r["ref"] for r in records("risks")} == {f"RISK-00{n}" for n in range(1, 6)}
    assert record("iam-02")["suggested_skill"] == "control-testing-workpaper"
    with pytest.raises(ValueError):
        record("NOPE-1")
    json.dumps([s, records("controls"), record("FND-001"), skills()])
    assert store.path.read_bytes() == before


# Public demo ---------------------------------------------------------------


@pytest.fixture
def public(tmp_path):
    return create_app(tmp_path / "public", public=True)


def visitor(app):
    c = TestClient(app)
    assert "Open the demo" in c.get("/").text
    assert "Juniper Ridge Clinics" in c.post("/login").text
    return c


def test_public_visitors_never_see_each_other(public):
    one, two = visitor(public), visitor(public)
    post(one, "/settings/workspace", organization="Changed by one", appetite="4")
    assert "Changed by one" in one.get("/").text
    assert "Changed by one" not in two.get("/").text
    assert "Changed by one" not in visitor(public).get("/").text
    master = public.state.sandboxes.master().connect()
    assert master.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0
    master.close()


def test_public_demo_walks_from_failure_to_closed_finding(public):
    c = visitor(public)
    db = public.state.sandboxes.get(c.cookies["workbench_session"]).connect()
    control = db.execute("SELECT * FROM controls WHERE ref = 'IAM-02'").fetchone()
    finding = dict(db.execute("SELECT * FROM findings WHERE control_id = ?", (control["id"],)).fetchone())
    fields = {k: finding[k] for k in ("title", "description", "severity", "owner", "opened_on", "due_on", "control_id", "source")}
    closing = {**fields, "status": "closed", "closure_note": "Turned on for both accounts."}
    assert "needs a passing test first" in post(c, f"/findings/{finding['id']}/edit", **closing).text
    assert "2 failed" in post(c, "/checks", control_id=control["id"], sample="found", action="preview").text
    assert "can now be closed" in post(c, "/checks", control_id=control["id"], sample="fixed", action="record").text
    assert "Saved." in post(c, f"/findings/{finding['id']}/edit", **closing).text
    assert verify_log(db) is None
    db.close()


def test_public_demo_takes_no_files_or_account_changes(public):
    c = visitor(public)
    for page in ("/evidence/new", "/checks", "/frameworks"):
        assert 'type="file"' not in c.get(page).text
    csv = ("mine.csv", b"ref,title\nX-1,Mine\n")
    assert "Choose a CSV file" in post(c, "/frameworks", files={"file": csv}, name="Mine").text
    values = {"title": "Kept", "description": "", "collected_on": date.today().isoformat(), "valid_until": (date.today() + timedelta(30)).isoformat()}
    post(c, "/evidence/new", files={"file": ("secret.txt", b"private words")}, **values)
    folder = public.state.sandboxes.get(c.cookies["workbench_session"]).files
    assert not any(b"private words" in p.read_bytes() for p in folder.iterdir())
    for action in ("user", "password", "toggle-user", "starter"):
        assert post(c, f"/settings/{action}").status_code == 403
    assert post(c, "/settings/workspace", organization="x" * 250_000, appetite="4").status_code == 413


def test_public_copies_expire_fill_up_and_close(public, monkeypatch):
    from workbench import sandbox

    boxes = public.state.sandboxes
    c = visitor(public)
    cookie = c.cookies["workbench_session"]
    folder = boxes.get(cookie).folder
    monkeypatch.setattr(sandbox, "MAX_VISITORS", 1)
    assert TestClient(public).post("/login").status_code == 503
    boxes._seen = {k: v - sandbox.IDLE_SECONDS - 1 for k, v in boxes._seen.items()}
    assert "Open the demo" in c.get("/").text and not folder.exists()
    c = visitor(public)
    folder = boxes.get(c.cookies["workbench_session"]).folder
    cookie = c.cookies["workbench_session"]
    assert "Open the demo" in post(c, "/logout").text and boxes.get(cookie) is None
    visitor(public)
    assert not folder.exists()


def test_public_demo_dates_follow_the_calendar(public, monkeypatch):
    before = public.state.sandboxes.master().folder
    monkeypatch.setattr(core, "today", lambda: date.today() + timedelta(1))
    assert public.state.sandboxes.master().folder != before
