"""Storage: one SQLite file plus a folder of evidence files."""

import hashlib
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE, name TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin','contributor','auditor')),
  password TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
  csrf TEXT NOT NULL, expires_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS frameworks (
  id INTEGER PRIMARY KEY, key TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
  version TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS requirements (
  id INTEGER PRIMARY KEY, framework_id INTEGER NOT NULL REFERENCES frameworks(id),
  ref TEXT NOT NULL, grp TEXT NOT NULL DEFAULT '', title TEXT NOT NULL, text TEXT NOT NULL DEFAULT '',
  UNIQUE (framework_id, ref));
CREATE TABLE IF NOT EXISTS controls (
  id INTEGER PRIMARY KEY, ref TEXT NOT NULL UNIQUE, title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT '', owner TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'not_started', status_reason TEXT NOT NULL DEFAULT '',
  test_every_days INTEGER NOT NULL DEFAULT 90, engine_check TEXT NOT NULL DEFAULT '',
  archived INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS control_requirements (
  control_id INTEGER NOT NULL REFERENCES controls(id), requirement_id INTEGER NOT NULL REFERENCES requirements(id),
  PRIMARY KEY (control_id, requirement_id));
CREATE TABLE IF NOT EXISTS evidence (
  id INTEGER PRIMARY KEY, ref TEXT NOT NULL UNIQUE, title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT 'upload', link TEXT NOT NULL DEFAULT '', filename TEXT NOT NULL DEFAULT '',
  stored TEXT NOT NULL DEFAULT '', sha256 TEXT NOT NULL DEFAULT '', size INTEGER NOT NULL DEFAULT 0,
  collected_on TEXT NOT NULL, valid_until TEXT NOT NULL, added_by TEXT NOT NULL DEFAULT '',
  archived INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS evidence_controls (
  evidence_id INTEGER NOT NULL REFERENCES evidence(id), control_id INTEGER NOT NULL REFERENCES controls(id),
  PRIMARY KEY (evidence_id, control_id));
CREATE TABLE IF NOT EXISTS tests (
  id INTEGER PRIMARY KEY, control_id INTEGER NOT NULL REFERENCES controls(id), tested_on TEXT NOT NULL,
  result TEXT NOT NULL CHECK (result IN ('pass','fail')), tester TEXT NOT NULL, notes TEXT NOT NULL DEFAULT '',
  evidence_id INTEGER REFERENCES evidence(id));
CREATE TABLE IF NOT EXISTS risks (
  id INTEGER PRIMARY KEY, ref TEXT NOT NULL UNIQUE, title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT '', owner TEXT NOT NULL DEFAULT '',
  likelihood INTEGER NOT NULL, impact INTEGER NOT NULL,
  residual_likelihood INTEGER NOT NULL, residual_impact INTEGER NOT NULL,
  treatment TEXT NOT NULL DEFAULT 'mitigate', treatment_plan TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open', review_on TEXT NOT NULL, archived INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS risk_controls (
  risk_id INTEGER NOT NULL REFERENCES risks(id), control_id INTEGER NOT NULL REFERENCES controls(id),
  PRIMARY KEY (risk_id, control_id));
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY, ref TEXT NOT NULL UNIQUE, title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'medium', owner TEXT NOT NULL DEFAULT '', opened_on TEXT NOT NULL,
  due_on TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open', control_id INTEGER REFERENCES controls(id),
  source TEXT NOT NULL DEFAULT 'manual', closure_note TEXT NOT NULL DEFAULT '', closed_on TEXT NOT NULL DEFAULT '',
  archived INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS policies (
  id INTEGER PRIMARY KEY, ref TEXT NOT NULL UNIQUE, title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
  owner TEXT NOT NULL DEFAULT '', version TEXT NOT NULL DEFAULT '1.0', status TEXT NOT NULL DEFAULT 'draft',
  approved_by TEXT NOT NULL DEFAULT '', approved_on TEXT NOT NULL DEFAULT '', review_on TEXT NOT NULL,
  body TEXT NOT NULL DEFAULT '', archived INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS policy_controls (
  policy_id INTEGER NOT NULL REFERENCES policies(id), control_id INTEGER NOT NULL REFERENCES controls(id),
  PRIMARY KEY (policy_id, control_id));
CREATE TABLE IF NOT EXISTS vendors (
  id INTEGER PRIMARY KEY, ref TEXT NOT NULL UNIQUE, title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
  tier TEXT NOT NULL DEFAULT 'medium', data_shared TEXT NOT NULL DEFAULT '', owner TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'in_review', last_review TEXT NOT NULL DEFAULT '', review_on TEXT NOT NULL,
  notes TEXT NOT NULL DEFAULT '', archived INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS activity (
  id INTEGER PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  subject TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '', prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
"""

GENESIS = "0" * 64


class Store:
    def __init__(self, folder: Path):
        self.folder = Path(folder)
        self.path = self.folder / "workbench.db"
        self.files = self.folder / "evidence"

    def prepare(self) -> None:
        self.files.mkdir(parents=True, exist_ok=True)
        db = self.connect()
        try:
            db.executescript(SCHEMA)
        finally:
            db.close()

    def connect(self, readonly: bool = False) -> sqlite3.Connection:
        if readonly:
            db = sqlite3.connect(f"{self.path.resolve().as_uri()}?mode=ro", uri=True, check_same_thread=False)
        else:
            db = sqlite3.connect(self.path, check_same_thread=False)
        db.isolation_level = None
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("PRAGMA busy_timeout = 5000")
        return db


@contextmanager
def transaction(db: sqlite3.Connection):
    db.execute("BEGIN IMMEDIATE")
    try:
        yield db
    except BaseException:
        db.execute("ROLLBACK")
        raise
    db.execute("COMMIT")


def _entry_hash(prev: str, at: str, actor: str, action: str, subject: str, detail: str) -> str:
    return hashlib.sha256(json.dumps([prev, at, actor, action, subject, detail], ensure_ascii=False).encode()).hexdigest()


def log(db, actor: str, action: str, subject: str = "", detail: str = "") -> None:
    """Append to the activity log. Each entry carries the hash of the one before it."""
    last = db.execute("SELECT hash FROM activity ORDER BY id DESC LIMIT 1").fetchone()
    prev = last["hash"] if last else GENESIS
    at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    db.execute(
        "INSERT INTO activity (at, actor, action, subject, detail, prev_hash, hash) VALUES (?,?,?,?,?,?,?)",
        (at, actor, action, subject, detail, prev, _entry_hash(prev, at, actor, action, subject, detail)),
    )


def verify_log(db) -> int | None:
    """Return None when the chain is intact, else the ID of the first bad entry."""
    prev = GENESIS
    for row in db.execute("SELECT * FROM activity ORDER BY id"):
        expected = _entry_hash(prev, row["at"], row["actor"], row["action"], row["subject"], row["detail"])
        if row["prev_hash"] != prev or row["hash"] != expected:
            return row["id"]
        prev = row["hash"]
    return None


def setting(db, key: str, default: str = "") -> str:
    row = db.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(db, key: str, value: str) -> None:
    db.execute("INSERT INTO settings VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value", (key, value))
