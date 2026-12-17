#!/bin/bash
# Only for the freshly reconstructed VM filesystem. Never copy a private test disk.
set -euo pipefail
umask 077
run=$(realpath "$1")
root=$(realpath "$2")
arch=$3
runtime=$4
case $arch in arm64) cpu=arm64;; amd64) cpu=x64;; *) exit 2;; esac
[[ $root == "$run/repack-$arch/root" ]]
q=$(cd "$(dirname "$0")" && pwd)
src=$(cd "$q/../.." && pwd)
lib=$root/usr/local/lib/fidont-tests
sudo test ! -e "$lib"
sudo test ! -e "$root/etc/systemd/system/fidont-dashboard-tests.service"
dest=$(mktemp -d "$run/public-$arch-XXXXXX")
name=node-v24.22.0-linux-$cpu
install -m 755 "$runtime/$name/bin/node" "$dest/node"
tar -xOf "$runtime/$name.tar.xz" "$name/LICENSE" > "$dest/NODE-LICENSE"
install -m 755 "$run/qualification/fidont-test-$arch" "$dest/fidont-test"
install -m 755 "$run/out/fidont-pi-$arch" "$dest/fidont-pi"
install -m 755 "$src/pi-runner/scripts/fidont-usb-gadget.sh" "$dest/gadget.sh"
install -m 755 "$q/fixture.sh" "$dest/"
install -m 600 "$q"/{dashboard.cjs,profiles.cjs,dashboard.sh,usb-events.awk,expectations.json} "$dest/"
install -m 600 "$src/metadata/fidont_mds3_metadata.json" "$dest/metadata.json"
sudo cat "$root/var/lib/fidont/store.bin" > "$dest/factory.bin"
"$run/out/fidont-provision-store-linux-arm64" --validate-release-store "$dest/factory.bin"
python3 - "$dest" "$arch" "$q/reference.lock.json" "$src/BUILD_PROVENANCE.json" <<'PY'
import hashlib, json, sys
from pathlib import Path
root, arch = Path(sys.argv[1]), sys.argv[2]
pins, prov = [json.loads(Path(f).read_text()) for f in sys.argv[3:]]
for name in ("node","fidont-pi","fidont-test"):
    with (root/name).open("rb") as fd:
        head=fd.read(20)
    if head[:6]!=bytes.fromhex("7f454c460201") or int.from_bytes(head[18:20],"little")!={"arm64":183,"amd64":62}[arch]:
        raise ValueError("Incorrect ELF architecture for "+name)
parts=(root/"fidont-pi").read_bytes().split(b'FIDONT_BUILD_IDENTITY={"version":"')
if len(parts)!=2:
    raise ValueError("Missing or ambiguous daemon identity")
build=json.loads(b'{"version":"'+parts[1].split(bytes([0]))[0])["build"]
identity=":".join(build[k] for k in ("fidont_commit","source_sha256","opensk_commit","vendor_sha256","target"))
if ("FIDONT_TEST_ID="+identity+";").encode() not in (root/"fidont-test").read_bytes():
    raise ValueError("Native runner does not match daemon")
if build["fidont_commit"]!=prov["fidont_vm_commit"] or build["source_sha256"]!=prov["source_sha256"]:
    raise ValueError("Source identity mismatch")
files={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(root.iterdir())}
if files["node"]!=pins["node"][arch] or files["NODE-LICENSE"]!="5888dbb9a1d2b18f2c3e6c5f6af1b39de658372b402a0577b002777f14c62ace":
    raise ValueError("Node or license mismatch")
build.update(arch=arch,rust_only=True,files=files,source_dirty=prov["source_dirty"],node_version=pins["node_version"])
(root/"build.json").write_text(json.dumps(build,sort_keys=True)+"\n")
PY
(cd "$dest"; sha256sum -- * > SHA256SUMS)
sudo install -d -m 700 "$lib"
sudo cp -R "$dest/." "$lib/"
sudo chown -R root:root "$lib"
sudo bash -ec 'cd "$1";sha256sum --check --status SHA256SUMS' _ "$lib"
sudo install -m 644 "$q/fidont-dashboard-tests.service" "$root/etc/systemd/system/"
