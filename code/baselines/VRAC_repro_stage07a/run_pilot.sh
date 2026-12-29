#!/usr/bin/env bash
set -Eeuo pipefail
cd -- "$(dirname -- "$0")"
for kind in iid noniid; do
  for variant in baseline optimized; do
    bash run_flbl2.sh --kind "$kind" --variant "$variant" --rounds 2
  done
done
