"""Public demo: every visitor gets a private, short-lived copy of the made-up workspace."""

import hashlib
import shutil
import threading
import time
from pathlib import Path

from . import auth, core
from .db import Store
from .demo import build

IDLE_SECONDS = 2 * 3600
MAX_VISITORS = 150
MAX_POST = 200_000
MAX_DATABASE = 2 * 1024 * 1024


class Busy(Exception):
    pass


class Sandboxes:
    def __init__(self, folder: Path):
        self.folder = Path(folder)
        self._lock = threading.Lock()
        self._seen: dict[str, float] = {}
        self._master: tuple[str, Store] | None = None
        shutil.rmtree(self.folder / "visitors", ignore_errors=True)
        self.master()

    def master(self) -> Store:
        """The workspace that copies are made from, rebuilt each day so its dates stay current."""
        with self._lock:
            return self._fresh_master()

    def _fresh_master(self) -> Store:
        day = core.today().isoformat()
        if self._master is None or self._master[0] != day:
            folder = self.folder / f"master-{day}"
            shutil.rmtree(folder, ignore_errors=True)
            store = Store(folder)
            store.prepare()
            build(store)
            self._master = (day, store)
        return self._master[1]

    def _store(self, name: str) -> Store:
        return Store(self.folder / "visitors" / name)

    def _sweep(self) -> None:
        cutoff = time.monotonic() - IDLE_SECONDS
        for name in [n for n, seen in self._seen.items() if seen < cutoff]:
            del self._seen[name]
            shutil.rmtree(self._store(name).folder, ignore_errors=True)

    def _clear_leftovers(self) -> None:
        """Delete closed copies again: Windows can't delete a file while a request still has it open."""
        visitors = self.folder / "visitors"
        for folder in visitors.iterdir() if visitors.exists() else ():
            if folder.name not in self._seen:
                shutil.rmtree(folder, ignore_errors=True)

    def open(self) -> str:
        """Make a copy for a new visitor and return the token that opens it."""
        with self._lock:
            self._sweep()
            self._clear_leftovers()
            if len(self._seen) >= MAX_VISITORS:
                raise Busy
            master = self._fresh_master()
            db = master.connect()
            try:
                user_id = db.execute("SELECT id FROM users WHERE username = 'demo'").fetchone()["id"]
                token = auth.start_session(db, user_id)
                name = _name(token)
                shutil.copytree(master.folder, self._store(name).folder)
                db.execute("DELETE FROM sessions")
            finally:
                db.close()
            self._seen[name] = time.monotonic()
            return token

    def get(self, token: str | None) -> Store | None:
        """Return the visitor's own copy, or None when it was never made or has been deleted."""
        if not token:
            return None
        name = _name(token)
        with self._lock:
            self._sweep()
            if name not in self._seen:
                return None
            self._seen[name] = time.monotonic()
        return self._store(name)

    def close(self, token: str | None) -> None:
        if token:
            name = _name(token)
            with self._lock:
                if self._seen.pop(name, None) is not None:
                    shutil.rmtree(self._store(name).folder, ignore_errors=True)


def _name(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
