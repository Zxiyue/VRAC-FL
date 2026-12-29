#!/usr/bin/env bash
set -Eeuo pipefail
cd -- "$(dirname -- "$0")"
home="${VRAC_HOME:-/root/VRAC}"; py="${VRAC_PYTHON:-$home/.venvs/v33/bin/python}"
"$py" acceptance.py gates --home "$home"
tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
for kind in iid noniid; do
  pointer="$home/outputs/repro_stage05f/pilot_$kind.txt"; rm -f "$pointer"
  bash run_cui.sh --backend native --allow-adapted-fl --coordinators 31 --kind "$kind" --rounds 3 --oracle | tee "$tmp"
  archive=$(awk '/^PASS \/.*\.zip$/{print $2}' "$tmp" | tail -n 1)
  [[ -f "$archive" ]]; "$py" verify_archive.py "$archive"
  printf '%s\n' "$archive" > "$pointer"
done
"$py" acceptance.py pilots --home "$home"
