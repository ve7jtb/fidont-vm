#!/bin/bash
# Run only on a disposable QEMU overlay with the read-only qualification disk.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
mode=${1:-integrity}
case "$mode" in integrity|regression) ;; *) exit 2;; esac
export FIDONT_SESSION=${2:?session UUID required} FIDONT_FIXTURE=1
[[ $FIDONT_SESSION =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]
test "$(findmnt -n -o LABEL -T "$PWD")" = FIDONT-TEST
source_dev=$(findmnt -n -o SOURCE -T "$PWD")
block=/sys/block/${source_dev##*/}
[[ $(cat "$block/serial") == FIDONT-TEST && $(cat "$block/ro") == 1 ]]
[[ $(ls /sys/class/net) == lo ]] || { echo "Offline guest required" >&2; exit 1; }

sha256sum --check --status SHA256SUMS
state=/run/fidont-test
report=/run/fidont-qualification
mkdir -p "$report"
exec 9>/run/fidont-qualification.lock
flock -n 9 || exit 1
if [[ -e $state ]]; then
    echo failed > "$report/status"
    echo "Interrupted session. Discard overlay." >&2
    exit 1
fi
mkdir -m 700 "$state"
echo "$FIDONT_SESSION" > "$report/session"
rm -f "$report"/{result.json,report.html,pcsc.log,original.json,rust-life.json,reference-life.json}
echo running > "$report/status"
rm -f "$report/rust.json" "$report/reference.json"
gadget=$PWD/gadget.sh
# Disposable overlay only. Restarting export services would expose the test device.
verify_stopped(){
    local attempt
    for attempt in {1..50}; do
        if [[ ! -e /sys/kernel/config/usb_gadget/fidont && ! -e /dev/hidg0 && ! -e /dev/hidraw0 ]] &&
           ! grep -qs ' /dev/ffs-ccid functionfs ' /proc/mounts && ! pgrep -x fidont-pi >/dev/null; then
            return 0
        fi
        sleep .1
    done
    echo "USB fixture teardown incomplete" >&2
    return 1
}
cleanup(){
    result=$?
    trap - EXIT
    set +e
    if [[ -n ${child:-} ]]; then kill "$child"; wait "$child"; fi
    if [[ -n ${pid:-} ]]; then kill "$pid"; wait "$pid"; fi
    if [[ -s "$state/before" ]]; then
        sha256sum -c --status "$state/before" || result=1
    else
        result=1
    fi
    if [[ ${staged:-0} == 1 ]]; then
        "$gadget" stop || result=1
        verify_stopped || result=1
    fi
    if (( result )); then
        # Only bounded counts, never raw commands, credentials or keys.
        { echo "exit=$result"; echo "phase=$phase"
          echo "daemon_errors=$(grep -Eic 'error|panic|failed' "$state/daemon.log" 2>/dev/null || :)"
        } > "$report/failure.txt"
    fi
    rm -rf -- "$state" || result=1
    [[ ! -e $state ]] || result=1
    dmesg | awk '/End Point Request ERROR: -108/{expected++;next}
        /End Point Request ERROR:/{unexpected++}
        END{print "disconnect=" expected+0; print "unexpected=" unexpected+0; exit unexpected>0}' > "$report/usb.log" || result=1
    timeout 60 ./node report.cjs "$mode" "$result" || result=1
    if (( result )); then echo failed > "$report/status"; else echo passed > "$report/status"; fi
    exit "$result"
}
phase=preflight
trap cleanup EXIT
trap 'exit 1' TERM INT
systemctl stop systemd-networkd-wait-online.service || :
for n in {1..100}; do
    [[ -s /var/lib/fidont/scp_keys.bin && ! -e /var/lib/fidont/store.initialize ]] && break
    sleep 1
done
[[ -s /var/lib/fidont/scp_keys.bin && ! -e /var/lib/fidont/store.initialize ]]
systemctl is-active --quiet fidont-pi
timeout 90 ./node preflight.cjs > "$report/preflight.json"
systemctl stop virtualhere fidont-pi fidont-usb-gadget
if pgrep -x vhusbd || pgrep -x usbipd || pgrep -x fidont-pi; then exit 1; fi
sha256sum /var/lib/fidont/{scp_keys,store}.bin /etc/default/fidont-pi > "$state/before"
set -a
source /etc/default/fidont-pi
set +a
[[ $FIDONT_CREDENTIAL_MANAGEMENT == full ]]
staged=1
launch(){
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
    [[ -e /dev/hidraw0 && ! -e $state/store.initialize ]] || { echo "readiness timeout" >&2; exit 1; }
    sleep 2
}
stop_candidate(){
    kill "$pid"
    wait "$pid" || true
    unset pid
    "$gadget" stop
    verify_stopped
}
run_group(){
    local name=$1
    phase=$name
    shift
    timeout 1500 ./node reference.cjs "$@" > "$report/$name.json" &
    child=$!
    while kill -0 "$child" 2>/dev/null; do
        if [[ -e $state/restart ]]; then
            access=$(cat "$state/restart")
            case "$access" in full|off|read-only) export FIDONT_CREDENTIAL_MANAGEMENT="$access";; *) exit 1;; esac
            stop_candidate
            "$gadget" local-test composite
            launch
            rm "$state/restart"
        fi
        sleep .25
    done
    local rc=0
    wait "$child" || rc=$?
    unset child
    ((rc==0)) || return "$rc"
    grep -q '"ok":true' "$report/$name.json"
}
for runner in rust reference; do
    phase=$runner
    "$gadget" local-test composite
    # Prevalidated release seed supplied on the read-only disk, never the active store.
    install -m 600 factory.bin "$state/store.bin"
    echo seeded > "$state/store.initialize"
    launch
    # HTTP supplies dashboard status, dynamic metadata and UI-only management actions.
    timeout 10 bash -c 'exec 3<>/dev/tcp/127.0.0.1/18088; printf "GET /api/qualification HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n" >&3; cat <&3' | grep -F '"state":"running"' >/dev/null
    timeout 20 bash -c 'exec 3<>/dev/tcp/127.0.0.1/18088; printf "GET /api/metadata HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n" >&3; cat <&3' | sed '1,/^\r$/d' > "$state/live.json"
    if [[ "$runner" == rust ]]; then
        timeout 300 ./fidont-test "$mode" > "$report/rust.json"
        timeout 120 ./node reference.cjs check-rust metadata.json
    else
        timeout 360 ./node reference.cjs "$mode" metadata.json > "$report/reference.json"
    fi
    grep -q '"ok":true' "$report/$runner.json"
    cat "$report/$runner.json"
    if [[ $mode == regression ]]; then
        run_group "$runner-life" lifecycle metadata.json "$runner"
        if [[ $runner == reference ]]; then run_group original original metadata.json; fi
    fi
    # PC/SC claims the CCID interface. Only try it after all direct USB exchanges.
    if [[ $runner == reference ]] && command -v fidont-ccid-client >/dev/null && command -v pcscd >/dev/null; then
        timeout 45 fidont-ccid-client --reader FIDOnt --suite cleartext --cmd get-info > "$report/pcsc.log"
        grep -q 'AuthenticatorGetInfo OK' "$report/pcsc.log"
    fi
    stop_candidate
    rm -f "$state"/{pid,scp_keys.bin,store.bin}
done
