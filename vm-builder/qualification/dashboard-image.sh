#!/bin/bash
# Produce a separate private image. Never install the suite on the running host.
set -euo pipefail
umask 077
q=$(cd "$(dirname "$0")" && pwd)
run=$(realpath "$1")
input=$(realpath "$2")
a=$3
[[ -f "$input/native/fidont-native-cases-$a" ]] || { echo "Missing private native suite" >&2; exit 1; }
case "$a" in arm64) node=arm64;; amd64) node=x64;; *) exit 2;; esac
out=$run/out
base=$out/fidont-ctap23-$a.qcow2
dest=$PWD/FIDOnt-dashboard-$a.qcow2
[[ ! -e $dest && ! -L $dest ]]
tmp=$(mktemp -d "$PWD/.prepare-$a-XXXXXX")
mkdir "$tmp"/{root,tests}
cleanup(){
    set +e
    for m in tests root; do
        if mountpoint -q "$tmp/$m"; then sudo umount "$tmp/$m" || exit 1; fi
    done
    if [[ -n ${loop:-} ]]; then sudo losetup -d "$loop" || exit 1; fi
    rm -rf -- "$tmp"
}
trap cleanup EXIT
qemu-img check "$base"
qemu-img convert -f qcow2 -O raw "$base" "$tmp/disk"
loop=$(sudo losetup -fP --show "$tmp/disk")
sudo mount -o nosuid,nodev,noexec "${loop}p2" "$tmp/root"
sudo test -f "$tmp/root/var/lib/fidont/store.initialize"
sudo test ! -e "$tmp/root/var/lib/fidont/scp_keys.bin"
sudo cat "$tmp/root/var/lib/fidont/store.bin" > "$tmp/factory"
bash "$q/payload.sh" "$a" "$run/qualification/fidont-test-$a" "node-v24.22.0-linux-$node/bin/node" "$input" "$tmp/payload" "$tmp/factory" "$out/fidont-provision-store-linux-arm64" "$out/fidont-pi-$a"
sudo mount -o loop,ro,nosuid,nodev,noexec "$tmp/payload" "$tmp/tests"
lib="$tmp/root/usr/local/lib/fidont-tests"
# Replace the public runner only in this mounted private image copy.
if sudo test -d "$lib"; then
    sudo grep -q '"rust_only": true' "$lib/build.json"
    sudo mv "$lib" "$tmp/original"
    sudo chown -R "$(id -u):$(id -g)" "$tmp/original"
fi
sudo install -d -m 0700 "$lib"
sudo cp -a "$tmp/tests/." "$lib/"
sudo chmod 0700 "$lib"
if sudo test -f "$tmp/original/NODE-LICENSE"; then
    sudo install -m 644 "$tmp/original/NODE-LICENSE" "$lib/"
fi
sudo install -m 0600 "$q"/dashboard.{sh,cjs} "$q/profiles.cjs" "$q/expectations.json" "$lib/"
sudo install -m 0644 "$q/fidont-dashboard-tests.service" "$tmp/root/etc/systemd/system/"
sudo bash -ec 'cd "$1"; sha256sum --check --status SHA256SUMS; sha256sum dashboard.cjs profiles.cjs dashboard.sh expectations.json >> SHA256SUMS' _ "$lib"
sudo umount "$tmp/tests" "$tmp/root"
sudo losetup -d "$loop"
loop=
qemu-img convert -c -f raw -O qcow2 "$tmp/disk" "$tmp/private"
qemu-img check "$tmp/private"
mv "$tmp/private" "$dest"
sha256sum "$dest" > "$dest.sha256"
