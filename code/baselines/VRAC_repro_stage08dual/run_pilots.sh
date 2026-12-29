#!/usr/bin/env bash
set -Eeuo pipefail
cd -- "$(dirname -- "$0")"
home="${VRAC_HOME:-/root/VRAC}"
py="${VRAC_PYTHON:-$home/.venvs/v33/bin/python}"
export VRAC_BASE="${VRAC_BASE:-$home/revisions/VRAC_v37}"
"$py" acceptance.py gates --home "$home"
tmp=$(mktemp);trap 'rm -f "$tmp"' EXIT
archives=()
for kind in iid noniid; do
  bash run_dual.sh --kind "$kind" --rounds 3 --oracle --device "${VRAC_DEVICE:-cuda:0}" --data "${VRAC_DATA:-$home/data}" | tee "$tmp"
  archives+=("$(sed -n 's/^PASS //p' "$tmp" | tail -1)")
  [[ -f "${archives[-1]}" ]]
done
"$py" acceptance.py pilots --home "$home" "${archives[@]}"
