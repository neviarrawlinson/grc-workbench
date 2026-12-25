#!/bin/sh
# Usage: ./start.sh        your own workspace
#        ./start.sh demo   the made-up demo
set -e
cd "$(dirname "$0")"
[ -x .venv/bin/python ] || python3 -m venv .venv
.venv/bin/python -m pip install -q --disable-pip-version-check -r requirements.txt
exec .venv/bin/python -m workbench "$@"
