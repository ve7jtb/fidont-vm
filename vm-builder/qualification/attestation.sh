#!/bin/bash
# Runs only inside a fresh offline QEMU overlay. Discard the overlay afterwards.
set -euo pipefail
umask 077
cd /mnt/test
[[ $(systemd-detect-virt) =~ ^(kvm|qemu)$ && $(ls /sys/class/net) == lo ]]
[[ $(findmnt -n -o LABEL -T "$PWD") == FIDONT-TEST ]]
[[ $(cat /sys/block/$(basename "$(findmnt -n -o SOURCE -T "$PWD")")/ro) == 1 ]]
sha256sum -c --status SHA256SUMS
cmp fidont-pi /usr/local/bin/fidont-pi
state=/run/fidont-test
report=/run/fidont-qualification
[[ ! -e $state && ! -e /run/fidont-dashboard-job ]]
exec 8>>/run/fidont-install.lock
flock -n 8
exec 9>>/run/fidont-qualification.lock
flock -n 9
mkdir -p "$report"
mkdir "$state"
for i in {1..150};do [[ -s /var/lib/fidont/scp_keys.bin && ! -e /var/lib/fidont/store.initialize ]] && break;sleep 1;done
export FIDONT_SESSION=$(cat /proc/sys/kernel/random/uuid)
timeout 120 ./node preflight.cjs > "$report/preflight.json"
sha256sum /var/lib/fidont/store.bin /var/lib/fidont/scp_keys.bin /etc/default/fidont-pi > "$state/before"
systemctl stop virtualhere fidont-pi fidont-usb-gadget
export FIDONT_FIXTURE=1 FIDONT_CREDENTIAL_MANAGEMENT=full
echo "$FIDONT_SESSION" >"$report/session"
echo running >"$report/status"
teardown(){
    if [[ -n ${pid:-} ]];then kill "$pid" || :; wait "$pid" || :; unset pid; fi
    ./gadget.sh stop
}
trap 'teardown;echo failed >"$report/status"' EXIT
fail=0
for runner in rust reference;do
    for bus in hid ccid;do
        id="$runner-$bus"
        echo "$id" > "$report/current"
        mkdir "$state/$id"
        install -m600 factory.bin "$state/store.bin"
        echo seeded > "$state/store.initialize"
        ./gadget.sh local-test composite
        ./fidont-pi --gadget-script "$PWD/gadget.sh" --hid-device /dev/hidg0 --ccid-ffs-dir /dev/ffs-ccid --store "$state/store.bin" --scp-keys "$state/scp_keys.bin" --http-addr 127.0.0.1:18088 --up-mode auto --gpio-pin none --led-pin none > "$state/$id/daemon.log" 2>&1 &
        pid=$!
        echo "$pid" > "$state/pid"
        for i in {1..200};do kill -0 "$pid" || exit 1; ./fixture.sh probe-hid ready && [[ ! -e $state/store.initialize ]] && break;sleep .3;done
        ./fixture.sh probe-hid ready && [[ ! -e $state/store.initialize ]]
        sleep 2
        ./node -e 'fetch("http://127.0.0.1:18088/api/metadata").then(r=>r.json()).then(j=>console.log(JSON.stringify(j)))' >"$report/$id.json"
        if [[ $runner == rust ]];then
            timeout 1200 ./fidont-test attestation "$bus" >"$report/$id.ndjson" || fail=1
        else
            FIDONT_TEST_BUS=$bus timeout 1200 ./node reference.cjs attestation metadata.json >"$report/$id.ndjson" || fail=1
        fi
        [[ $(wc -l <"$report/$id.ndjson") == 64 ]] || fail=1
        ./node -e 'fetch("http://127.0.0.1:18088/api/credentials").then(r=>r.json()).then(j=>require("node:assert").strictEqual(j.total,0))'
        teardown
        mv "$state/scp_keys.bin" "$state/$id/"
    done
done
sha256sum --check --status "$state/before"
trap - EXIT
rm -rf -- "$state"
if [[ $fail == 0 ]];then echo captured > "$report/status";else echo failed > "$report/status";exit 1;fi
