#!/usr/bin/env bash
# Disposable Touchly2 qualification. Hold the deployment lock until restoration.
set -euo pipefail
cd "${1:?Expected a completed build run directory}"
run="$PWD"
candidate="$run/out/fidont-pi-arm64"
test -x "$candidate"
"$candidate" --build-info | python3 -c 'import json,sys
from pathlib import Path
manifest=json.loads(Path("out/BUILD_PROVENANCE.json").read_text())
identity=json.load(sys.stdin)["build"]
for key in ("source_sha256", "opensk_commit", "vendor_sha256"):
    assert identity[key]==manifest[key]
print("Test source",identity["source_sha256"])'
cd source/fidont-pi-bundle/pi-runner
source scripts/deploy.sh
lock_deployment
systemctl is-active --quiet fidont-pi
test "$(cat /run/fidont-usb-mode)" = gadget
test "$(cat /run/fidont-usb-profile)" = composite
curl -fsS localhost:8080/api/status | python3 -c 'import json,sys; assert json.load(sys.stdin)["waiting_for_up"] is False'
state=$(mktemp -d "$run/teststate-XXXXXXXX")
echo fresh > "$state/store.initialize"
echo "$state" > "$run/active-test"
sudo sha256sum /var/lib/fidont/{store.bin,scp_keys.bin} /etc/default/fidont-pi > "$state/before"
unit="fidont-qualification-${state##*/}"
restore(){
 trap - EXIT INT TERM HUP
 set +e
 result=0
 sudo systemctl stop "$unit"
 sudo systemctl restart fidont-usb-gadget || result=1
 sudo systemctl start fidont-pi || result=1
 sleep 3
 systemctl is-active fidont-pi || result=1
 sudo sha256sum -c "$state/before" || result=1
 curl -fsS localhost:8080/api/status | python3 -c 'import json,sys; s=json.load(sys.stdin);print(s["build"],s["up_mode"],s["usb_profile"])' || result=1
 if (( result )); then exit 1; fi
}
trap restore EXIT
trap 'exit 1' INT TERM HUP
sudo systemctl stop fidont-pi
sudo "$PWD/scripts/fidont-usb-gadget.sh" gadget
session=$(tr -d '-' </proc/sys/kernel/random/uuid)
sudo systemd-run --setenv="FIDONT_QUALIFICATION=$session" --unit="$unit" --property=RuntimeMaxSec=210 --setenv=FIDONT_CREDENTIAL_MANAGEMENT=full "$candidate" --store "$state/store.bin" --http-addr 127.0.0.1:19086 --gpio-pin 17 --up-mode interactive --hid-device /dev/hidg0 --ccid-ffs-dir /dev/ffs-ccid --gadget-script "$PWD/scripts/fidont-usb-gadget.sh"
sleep 4
if ! systemctl is-active --quiet "$unit";then sudo journalctl -u "$unit" -n 12 --no-pager;exit 1;fi
sudo "$PWD/scripts/fidont-usb-gadget.sh" verify-mode gadget composite
echo "Qualification session $session"
echo "Ready. Finish by creating $state/done"
for i in $(seq 1 175);do test ! -e "$state/done" || break;sleep 1;done
