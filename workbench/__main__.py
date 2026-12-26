"""Command line: python -m workbench [run|demo|public-demo|verify|export|backup|reset-password|mcp]"""

import argparse
import getpass
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import webbrowser
import zipfile
from pathlib import Path

import yaml

from . import auth, core
from .db import Store, log, transaction, verify_log


def serve(folder: Path, host: str, port: int, demo: bool, open_browser: bool) -> None:
    import uvicorn

    from .app import create_app

    app = create_app(folder, demo=demo)
    if demo:
        from .demo import build

        build(app.state.store)
    url = f"http://localhost:{port}"
    print(f"\n  GRC Workbench is running at {url}\n  Data folder: {folder.resolve()}\n  Press Ctrl+C to stop.\n")
    if open_browser:
        threading.Timer(1.2, webbrowser.open, [url]).start()
    uvicorn.run(app, host=host, port=port, log_level="warning")


def serve_public(folder: Path, host: str, port: int) -> None:
    """Serve the demo to strangers. Each visitor gets a private copy that is deleted later."""
    import uvicorn

    from .app import create_app

    uvicorn.run(create_app(folder, public=True), host=host, port=port, log_level="warning")


def verify(store: Store) -> int:
    """Check the activity log and every stored evidence file."""
    db = store.connect(readonly=True)
    broken = verify_log(db)
    bad = [r["ref"] for r in db.execute("SELECT * FROM evidence ORDER BY ref") if core.evidence_intact(store.files, r) is False]
    count = db.execute("SELECT COUNT(*) FROM evidence WHERE stored != ''").fetchone()[0]
    db.close()
    print("Activity log: " + ("intact" if broken is None else f"BROKEN at entry {broken}"))
    print(f"Evidence files: {count - len(bad)} of {count} match their fingerprints" + (f". Changed or missing: {', '.join(bad)}" if bad else ""))
    return 1 if broken is not None or bad else 0


def export(store: Store, target: Path) -> int:
    """Write records as YAML files that can be kept in Git."""
    db = store.connect(readonly=True)
    tree = core.export_tree(db)
    db.close()
    target.mkdir(parents=True, exist_ok=True)
    for name, content in tree.items():
        (target / f"{name}.yaml").write_text(yaml.safe_dump(content, sort_keys=False, allow_unicode=True), encoding="utf-8")
    print(f"Wrote {len(tree)} files to {target.resolve()}")
    return 0


def backup(store: Store, target: Path) -> int:
    """Zip a consistent copy of the database with the evidence files."""
    if target.exists():
        print(f"{target} already exists. Choose another name.")
        return 1
    with tempfile.TemporaryDirectory() as folder:
        copy = sqlite3.connect(Path(folder) / "workbench.db")
        source = store.connect(readonly=True)
        source.backup(copy)
        source.close()
        copy.close()
        with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.write(Path(folder) / "workbench.db", "workbench.db")
            for path in sorted(store.files.iterdir()):
                archive.write(path, f"evidence/{path.name}")
    print(f"Backup saved to {target.resolve()}. To restore it, unzip it into an empty data folder.")
    return 0


def reset_password(store: Store, username: str) -> int:
    db = store.connect()
    user = db.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
    if not user:
        print(f"There is no user called {username}.")
        return 1
    try:
        with transaction(db):
            auth.set_password(db, user["id"], getpass.getpass("New password: "))
            db.execute("UPDATE users SET active = 1 WHERE id = ?", (user["id"],))
            log(db, "command line", "reset a password", username)
    except ValueError as error:
        print(error)
        return 1
    print("Password changed.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m workbench", description="A small, self-hosted GRC workbench.")
    parser.add_argument("command", nargs="?", default="run", choices=["run", "demo", "public-demo", "verify", "export", "backup", "reset-password", "mcp"])
    parser.add_argument("target", nargs="?", help="folder for export, file for backup, username for reset-password")
    parser.add_argument("--data", type=Path, default=None, help="data folder (default: ./data, or ./demo-data for the demo)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    folder = args.data or Path(os.environ.get("WORKBENCH_DATA", "demo-data" if args.command == "demo" else "data"))
    if args.command == "public-demo":
        with tempfile.TemporaryDirectory() as temporary:
            serve_public(args.data or Path(temporary), args.host, args.port)
        return 0
    if args.command in ("run", "demo"):
        if args.command == "demo" and args.data is None and folder.name == "demo-data" and folder.exists():
            shutil.rmtree(folder)  # rebuilt each time so its dates stay current
        serve(folder, args.host, args.port, args.command == "demo", not args.no_browser)
        return 0
    store = Store(folder)
    if not store.path.exists():
        print(f"There is no workspace in {folder.resolve()}.", file=sys.stderr)
        return 1
    if args.command in ("export", "backup", "reset-password") and not args.target:
        parser.error(f"{args.command} needs a target")
    if args.command == "verify":
        return verify(store)
    if args.command == "export":
        return export(store, Path(args.target))
    if args.command == "backup":
        return backup(store, Path(args.target))
    if args.command == "reset-password":
        return reset_password(store, args.target)
    from .mcp_server import serve as serve_mcp

    serve_mcp(store)
    return 0


if __name__ == "__main__":
    sys.exit(main())
