#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
cd -- "$(dirname -- "$0")"
here="$(pwd -P)"
root="${VRAC_HOME:-/root/VRAC}"
frozen="$root/revisions/VRAC_v39_ext"
dest="$root/revisions/VRAC_v39_mnist_fedavg"
expect=773b64646b0ab1c7357f21b68bc957e744ac743d4518e52acdc8dcbc29acc6da
sha256sum --quiet -c SHA256SUMS
mkdir -p "$root/revisions" "$root/outputs/v39_mnist_fedavg" "$root/exports/experiment_packages"
tmp="$(mktemp -d "$root/revisions/.fedavg-mnist-XXXXXXXX")"
trap 'rm -rf -- "$tmp"' EXIT
if [[ ! -e "$frozen" ]]; then
  unzip -q "$here/VRAC_v39_ext.zip" -d "$tmp"
  [[ "$(sha256sum "$tmp/VRAC_v39_ext/SHA256SUMS" | awk '{print $1}')" == "$expect" ]]
  (cd "$tmp/VRAC_v39_ext" && sha256sum --quiet -c SHA256SUMS)
  mv -T -- "$tmp/VRAC_v39_ext" "$frozen"
  echo "Installed frozen base $frozen"
else
  [[ -d "$frozen" && ! -L "$frozen" && -f "$frozen/SHA256SUMS" ]]
  [[ "$(sha256sum "$frozen/SHA256SUMS" | awk '{print $1}')" == "$expect" ]] || { echo "Frozen base differs; will not replace it"; exit 3; }
  (cd "$frozen" && sha256sum --quiet -c SHA256SUMS)
fi
if [[ -e "$dest" ]]; then
  [[ -d "$dest" && ! -L "$dest" && -f "$dest/SHA256SUMS" ]] || { echo "Unidentified existing overlay; will not replace it"; exit 3; }
  cmp -s "$dest/SHA256SUMS" "$here/SHA256SUMS" || { echo "Different existing overlay; will not replace it"; exit 3; }
  (cd "$dest" && sha256sum --quiet -c SHA256SUMS)
  echo "Identical overlay already installed; unchanged"
else
  mkdir "$tmp/overlay"
  while IFS= read -r line; do
    name="${line#*  }"
    mkdir -p "$tmp/overlay/$(dirname -- "$name")"
    cp -- "$here/$name" "$tmp/overlay/$name"
  done < SHA256SUMS
  cp SHA256SUMS "$tmp/overlay/"
  (cd "$tmp/overlay" && sha256sum --quiet -c SHA256SUMS)
  mv -T -- "$tmp/overlay" "$dest"
  echo "Installed $dest"
fi
echo "Run: cd $dest && bash run.sh all"
