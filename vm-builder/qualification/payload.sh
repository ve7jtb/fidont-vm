#!/bin/bash
# Build a read-only auxiliary disk from local trusted inputs, outside release artifacts.
set -euo pipefail
umask 077
arch=$1
bin=$2
node=$3
suite=$4
disk=$5
factory=$6
"$7" --validate-release-store "$factory"
root=$(cd "$(dirname "$0")/../.." && pwd)
case "$arch" in arm64|amd64) ;; *) exit 2;; esac
[[ ! -e "$disk.json" && ! -L "$disk.json" && ! -e "$disk" && ! -L "$disk" ]]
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
cp "$root/vm-builder/qualification/report.cjs" "$dir/"
python3 - "$dir" "$arch" "$root/vm-builder/qualification/reference.lock.json" <<'PY'
import pathlib, sys, hashlib, json, re
root, arch = pathlib.Path(sys.argv[1]), sys.argv[2]
for name in ("node","fidont-test","fidont-pi"):
    with (root/name).open("rb") as f:
        h = f.read(20)
    if h[:6]!=b"\x7fELF\x02\x01" or int.from_bytes(h[18:20],"little") != {"arm64":183,"amd64":62}[arch]:
        raise ValueError("Wrong ELF architecture for "+name)
identity = (root/"fidont-pi").read_bytes().split(b'FIDONT_BUILD_IDENTITY={"version":"')
if len(identity)!=2:
    raise ValueError("Missing or ambiguous daemon identity")
build = json.loads(b'{"version":"'+identity[1].split(b'\0')[0])["build"]
suite = json.loads((root/"suite.json").read_text())
ref = suite.pop("commit")
pins = json.loads(pathlib.Path(sys.argv[3]).read_text())
if (hashlib.sha256((root/"reference.cjs").read_bytes()).hexdigest() != pins["reference_sha256"]
        or hashlib.sha256(json.dumps(suite,sort_keys=True,separators=(",",":")).encode()).hexdigest()
        != pins["suite_content_sha256"]):
    raise ValueError("Unreviewed reference runner or suite content")
build["suite_content_sha256"] = pins["suite_content_sha256"]
for rev in [ref,build["fidont_commit"],build["opensk_commit"]]:
    if not re.fullmatch("[0-9a-f]{40}",rev):
        raise ValueError("Missing source revision")
build.update(arch=arch,reference=ref,files={p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                                         for p in sorted(root.iterdir())})
(root/"build.json").write_text(json.dumps(build,sort_keys=True)+"\n")
PY
(cd "$dir"; sha256sum build.json report.cjs fidont-pi factory.bin gadget.sh node fidont-test guest.sh fixture.sh cases.txt metadata.json reference.cjs suite.json > SHA256SUMS)
truncate -s 192M "$disk"
mkfs.ext4 -q -L FIDONT-TEST -d "$dir" "$disk"
cp "$dir/build.json" "$disk.json"
