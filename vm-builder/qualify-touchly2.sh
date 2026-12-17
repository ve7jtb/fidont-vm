#!/usr/bin/env bash
# Disposable Touchly2 qualification. Hold the deployment lock until restoration.
set -euo pipefail
cd "${1:?Expected a completed build run directory}"
run="$PWD"
# Hold the run against retirement from first read through final restoration.
exec 7<"$run"
flock -s 7
test ! -e "$run/.retiring-vm" && test ! -e "$run/.retired-vm" || exit 1
candidate="$run/out/fidont-pi-arm64"
test -x "$candidate"
# Bootstrap from the saved source archive before importing any build-run code.
(cd "$run" && sha256sum -c source.sha256)
python3 -IB - <<'VERIFY'
from pathlib import Path
import hashlib, json, sys, tarfile
root = Path("source/fidont-pi-bundle")
with tarfile.open("source.tar.gz") as archive:
    source = json.load(archive.extractfile("fidont-pi-bundle/BUILD_PROVENANCE.json"))
if root.is_symlink() or json.loads((root / "BUILD_PROVENANCE.json").read_text()) != source:
    raise SystemExit("Different source manifest")
inventory = {}
for path in root.rglob("*"):
    if path.is_symlink():
        raise SystemExit(f"Unexpected symlink: {path}")
    if path.is_file() and path != root / "BUILD_PROVENANCE.json":
        with path.open("rb") as f:
            inventory[path.relative_to(root).as_posix()] = dict(
                size_bytes=path.stat().st_size, sha256=hashlib.file_digest(f, "sha256").hexdigest())
if inventory != source["artifacts"]:
    raise SystemExit("Qualification source inventory mismatch")
sys.path.insert(0, str(root / "pi-runner/scripts"))
from release_provenance import verify_outputs, inventory_digest, builder_inventory_digest, vendor_digest
source.update(source_sha256=inventory_digest(inventory), builder_sha256=builder_inventory_digest(inventory),
              vendor_sha256=vendor_digest(inventory))
out = Path("out")
manifest = json.loads((out / "BUILD_PROVENANCE.json").read_text())
verify_outputs(out, set(manifest["applications"]) == {"arm64"}, bool(manifest["base_images"]), source)
print("Test source", source["source_sha256"])
VERIFY
cd source/fidont-pi-bundle/pi-runner
source scripts/deploy.sh
lock_deployment
systemctl is-active --quiet fidont-pi
test "$(cat /run/fidont-usb-mode)" = gadget
test "$(cat /run/fidont-usb-profile)" = composite
state=$(mktemp -d "$run/teststate-XXXXXXXX")
check_runtime(){
  curl --max-time 3 -fsS localhost:8080/api/status | python3 -I -c '
import json,sys
from pathlib import Path
s=json.load(sys.stdin)
fields=("version","build","up_mode","gpio_button","usb_mode","usb_profile","usb_udc")
identity={key:s[key] for key in fields}
if (s["waiting_for_up"] is not False or not s["hid_connected"] or not s["ccid_connected"]
        or s["usb_mode"]!="gadget" or s["usb_profile"]!="composite" or not s["usb_udc"]):
    raise SystemExit("USB endpoints not ready or presence pending")
saved=Path(sys.argv[1])
if sys.argv[2]=="before":
    saved.write_text(json.dumps(identity))
elif json.loads(saved.read_text())!=identity:
    raise SystemExit("Restored runtime differs from pre-test snapshot")
' "$state/runtime.json" "$1"
}
check_runtime before
echo fresh > "$state/store.initialize"
test ! -e "$run/active-test" || { echo "Previous qualification requires inspection" >&2; exit 1; }
echo "$state" > "$run/active-test"
sudo sha256sum /var/lib/fidont/{store.bin,scp_keys.bin} /etc/default/fidont-pi > "$state/before"
session=$(tr -d '-' </proc/sys/kernel/random/uuid)
unit="fidont-qualification-$session"
started=false
restore(){
 trap - EXIT INT TERM HUP
 set +e
 result=0
 if $started; then
   sudo systemctl stop "$unit" || result=1
   if systemctl is-active --quiet "$unit"; then
     echo "Qualification service still owns USB" >&2
     exit 1
   fi
 fi
 sudo systemctl restart fidont-usb-gadget || result=1
 sudo systemctl start fidont-pi || result=1
 sleep 3
 systemctl is-active fidont-pi || result=1
 sudo sha256sum -c "$state/before" || result=1
 check_runtime after || result=1
 sudo "$PWD/scripts/fidont-usb-gadget.sh" verify-mode gadget composite || result=1
 if (( result == 0 )); then
   mv "$run/active-test" "$state/restored" || result=1
 fi
 if (( result == 0 )); then echo "Original runtime and controller restored. Run host --check-composite."; fi
 if (( result )); then exit 1; fi
}
trap restore EXIT
trap 'exit 1' INT TERM HUP
sudo systemctl stop fidont-pi
sudo "$PWD/scripts/fidont-usb-gadget.sh" gadget
sudo systemd-run --setenv="FIDONT_QUALIFICATION=$session" --unit="$unit" --property=RuntimeMaxSec=210 --setenv=FIDONT_CREDENTIAL_MANAGEMENT=full "$candidate" --store "$state/store.bin" --http-addr 127.0.0.1:19086 --gpio-pin 17 --up-mode interactive --hid-device /dev/hidg0 --ccid-ffs-dir /dev/ffs-ccid --gadget-script "$PWD/scripts/fidont-usb-gadget.sh"
started=true
sleep 4
if ! systemctl is-active --quiet "$unit";then sudo journalctl -u "$unit" -n 12 --no-pager;exit 1;fi
sudo "$PWD/scripts/fidont-usb-gadget.sh" verify-mode gadget composite
echo "Qualification session $session"
echo "Ready. Finish by creating $state/done"
for i in $(seq 1 175);do test ! -e "$state/done" || break;sleep 1;done
