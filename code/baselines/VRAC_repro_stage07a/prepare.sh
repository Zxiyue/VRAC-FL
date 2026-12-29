#!/usr/bin/env bash
set -Eeuo pipefail
cd -- "$(dirname -- "$0")"
sha256sum --quiet -c AUTHOR_SHA256SUMS
export PATH="$PWD/.bin:$PATH"
home="${VRAC_HOME:-/root/VRAC}"
py="${VRAC_PYTHON:-$home/.venvs/v33/bin/python}"
# isolated dependencies; no upgrade in shared environment
"$py" -m pip install --target "$PWD/.deps" 'web3==7.13.0' 'python-dotenv==1.1.1'
npm install --ignore-scripts --no-audit --no-fund
node compile.cjs
PYTHONPATH="$PWD/.deps" "$py" -c 'import web3, requests, dotenv;print(web3.__version__)'
command -v ipfs >/dev/null || { echo "Missing Kubo (ipfs). Install a Kubo binary and rerun preflight."; exit 2; }
ipfs version
