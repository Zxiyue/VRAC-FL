#!/usr/bin/env bash
set -Eeuo pipefail
cd -- "$(dirname -- "$0")"
py="${VRAC_PYTHON:-${VRAC_HOME:-/root/VRAC}/.venvs/v33/bin/python}"
# Dedicated target; do not modify shared v33 dependencies.
"$py" -m pip install --only-binary=:all: --no-deps --require-hashes --target "$PWD/.deps" -r requirements-native.txt
PYTHONPATH="$PWD/.deps${PYTHONPATH:+:$PYTHONPATH}" "$py" -c 'from shen_crypto import Group;Group("native").backend_gate();print("NATIVE BACKEND PASS")'
