#!/bin/bash
# Build a read-only auxiliary disk from local trusted inputs, outside release artifacts.
set -euo pipefail
arch=$1
bin=$2
node=$3
suite=$4
disk=$5
factory=$6
"$7" --validate-release-store "$factory"
root=$(cd "$(dirname "$0")/../.." && pwd)
case "$arch" in arm64|amd64) ;; *) exit 2;; esac
[[ ! -e "$disk" && ! -L "$disk" ]]
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
install -m 600 "$factory" "$dir/factory.bin"
install -m 755 "$root/pi-runner/scripts/fidont-usb-gadget.sh" "$dir/gadget.sh"
install -m 755 "$node" "$dir/node"
install -m 755 "$8" "$dir/fidont-pi"
install -m 755 "$bin" "$dir/fidont-test"
install -m 755 "$root/vm-builder/qualification/guest.sh" "$root/vm-builder/qualification/fixture.sh" "$dir/"
cp "$root/pi-runner/src/bin/qualification/cases.txt" "$dir/"
cp "$root/metadata/fidont_mds3_metadata.json" "$dir/metadata.json"
cp "$suite"/{reference.cjs,suite.json} "$dir/"
(cd "$dir"; sha256sum fidont-pi factory.bin gadget.sh node fidont-test guest.sh fixture.sh cases.txt metadata.json reference.cjs suite.json > SHA256SUMS)
truncate -s 192M "$disk"
mkfs.ext4 -q -L FIDONT-TEST -d "$dir" "$disk"
