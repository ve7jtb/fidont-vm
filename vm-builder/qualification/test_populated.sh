#!/bin/bash
# Disposable QEMU overlay only. Build a populated test store entirely in RAM
# and bind it over the empty guest store until shutdown. Never edit the latter.
set -euo pipefail
umask 077
cd /usr/local/lib/fidont-tests
[[ $(systemd-detect-virt) =~ ^(kvm|qemu)$ && -e /run/dashboard-disposable-overlay ]]
[[ ! -e /run/fidont-test && ! -e /run/fidont-dashboard-job && ! -e /run/mock-store ]]
sha256sum -c --status SHA256SUMS
./node -e 'fetch("http://127.0.0.1:8080/api/credentials").then(r=>r.json()).then(j=>require("assert").strictEqual(j.total,0))'
systemctl stop virtualhere fidont-pi fidont-usb-gadget
trap 'systemctl start virtualhere fidont-usb-gadget fidont-pi' EXIT
mkdir /run/mock-store
unshare --net --mount --propagation private /bin/bash -euo pipefail <<'INNER'
ip link set lo up
mount -t sysfs sysfs /sys
mount -t configfs configfs /sys/kernel/config
export FIDONT_SESSION=$(cat /proc/sys/kernel/random/uuid)
export FIDONT_FIXTURE=1 FIDONT_CREDENTIAL_MANAGEMENT=full
state=/run/fidont-test
mkdir "$state"
mkdir -p /run/fidont-qualification
echo "$FIDONT_SESSION" >/run/fidont-qualification/session
echo running >/run/fidont-qualification/status
install -m600 factory.bin "$state/store.bin"
echo seeded > "$state/store.initialize"
./gadget.sh local-test composite
./fidont-pi --gadget-script "$PWD/gadget.sh" --hid-device /dev/hidg0 --ccid-ffs-dir /dev/ffs-ccid --store "$state/store.bin" --scp-keys "$state/scp_keys.bin" --http-addr 127.0.0.1:18088 --up-mode auto --gpio-pin none --led-pin none >"$state/log" 2>&1 &
pid=$!
echo "$pid" > "$state/pid"
trap 'kill "$pid" || :;wait "$pid" || :; ./gadget.sh stop' EXIT
for n in {1..100};do ./fixture.sh probe-hid ready && [[ ! -e $state/store.initialize ]] && break;sleep .4;done
sleep 2
./node reference.cjs boot-save metadata.json >"$state/seed.json"
./node - <<'JS'
const base='http://127.0.0.1:18088/api/credentials';
(async()=>{
 const list=await fetch(base).then(r=>r.json());
 require('assert').strictEqual(list.total,3);
 const r=await fetch(base+'?id='+list.credentials[0].id+'&action=disable&revision='+list.revision,{method:'POST'});
 require('assert').strictEqual(r.status,200);
})();
JS
./fidont-test lifecycle set-pin
kill "$pid";wait "$pid" || :
trap - EXIT
./gadget.sh stop
cp "$state"/{store,scp_keys}.bin /run/mock-store/
rm -rf -- "$state"
echo seeded > /run/fidont-qualification/status
INNER
mount --bind /run/mock-store /var/lib/fidont
echo 'Three synthetic credentials including one disabled, PIN set'
