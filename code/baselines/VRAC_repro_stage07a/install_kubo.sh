#!/usr/bin/env bash
# Optional pinned, project-local Kubo binary; no system-wide installation or daemon.
set -Eeuo pipefail
cd -- "$(dirname -- "$0")"
[[ "$(uname -s)" = Linux && "$(uname -m)" = x86_64 ]] || { echo "This installer targets Linux x86_64";exit 2; }
version=v0.32.1
name="kubo_${version}_linux-amd64.tar.gz"
url="https://dist.ipfs.tech/kubo/$version"
tmp=$(mktemp -d);trap 'rm -rf "$tmp"' EXIT
curl --fail --location --retry 2 "$url/$name" -o "$tmp/$name"
curl --fail --location --retry 2 "$url/$name.sha512" -o "$tmp/$name.sha512"
digest=$(awk 'NR==1{print $1}' "$tmp/$name.sha512")
[[ "$digest" =~ ^[0-9a-fA-F]{128}$ ]] || { echo "Invalid source checksum";exit 2; }
(cd "$tmp";printf '%s  %s\n' "$digest" "$name"|sha512sum -c -;tar -xzf "$name" kubo/ipfs)
mkdir -p .bin
install -m 0755 "$tmp/kubo/ipfs" .bin/ipfs
.bin/ipfs version
