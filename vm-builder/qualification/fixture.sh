#!/bin/bash
# Run only on a disposable QEMU overlay with the read-only qualification disk.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
mode=${1:-integrity}
case "$mode" in integrity|regression) ;; *) exit 2;; esac
source_dev=$(findmnt -n -o SOURCE -T "$PWD")
block=/sys/block/${source_dev##*/}
[[ $(cat "$block/serial") == FIDONT-TEST && $(cat "$block/ro") == 1 ]]
[[ $(ls /sys/class/net) == lo ]] || { echo "Offline guest required" >&2; exit 1; }

sha256sum --check --status SHA256SUMS
state=/run/fidont-test
mkdir -m 700 "$state"
report=/run/fidont-qualification
mkdir -p "$report"
echo running > "$report/status"
rm -f "$report/rust.json" "$report/reference.json"
gadget=$PWD/gadget.sh
restore=()
for unit in virtualhere fidont-usb-gadget fidont-pi;do
    if systemctl is-active --quiet "$unit";then restore+=("$unit");fi
done
cleanup(){
    result=$?
    trap - EXIT
    set +e
    if [[ -n ${pid:-} ]]; then kill "$pid"; wait "$pid"; fi
    if [[ -s "$state/before" ]]; then sha256sum -c --status "$state/before" || result=1; fi
    rm -rf -- "$state"
    "$gadget" stop || result=1
    if (( ${#restore[@]} )); then systemctl start "${restore[@]}" || result=1; fi
    if (( result )); then echo failed > "$report/status"; else echo passed > "$report/status"; fi
    exit "$result"
}
trap cleanup EXIT
trap 'exit 1' TERM INT
systemctl stop virtualhere fidont-pi fidont-usb-gadget
if pgrep -x vhusbd || pgrep -x usbipd || pgrep -x fidont-pi; then exit 1; fi
sha256sum /var/lib/fidont/{scp_keys,store}.bin /etc/default/fidont-pi > "$state/before"
set -a
source /etc/default/fidont-pi
set +a
for runner in rust reference; do
    "$gadget" local-test composite
    # Prevalidated release seed supplied on the read-only disk, never the active store.
    install -m 600 factory.bin "$state/store.bin"
    echo seeded > "$state/store.initialize"
    ./fidont-pi --gadget-script "$gadget" --hid-device /dev/hidg0 --ccid-ffs-dir /dev/ffs-ccid \
       --store "$state/store.bin" --scp-keys "$state/scp_keys.bin" --http-addr 127.0.0.1:18088 \
       --up-mode auto --gpio-pin none --led-pin none >"$state/daemon.log" 2>&1 &
    pid=$!
    echo "$pid" > "$state/pid"
    for i in {1..100}; do
        kill -0 "$pid" || { tail -4 "$state/daemon.log" >&2;exit 1; }
        if [[ -e /dev/hidraw0 && ! -e $state/store.initialize ]]; then break; fi
        sleep .2
    done
    sleep 2
    # Only verify dashboard state over HTTP. All CTAP traffic uses simulated USB.
    timeout 10 bash -c 'exec 3<>/dev/tcp/127.0.0.1/18088; printf "GET /api/qualification HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n" >&3; cat <&3' | grep -F '"state":"running"' >/dev/null
    if [[ "$runner" == rust ]]; then
        timeout 300 ./fidont-test "$mode" > "$report/rust.json"
    else
        timeout 360 ./node reference.cjs "$mode" metadata.json > "$report/reference.json"
    fi
    grep -q '"ok":true' "$report/$runner.json"
    cat "$report/$runner.json"
    kill "$pid";wait "$pid" || true
    unset pid
    "$gadget" stop
    rm -f "$state"/{pid,scp_keys.bin,store.bin}
done
