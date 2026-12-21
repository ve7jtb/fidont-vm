#!/bin/bash
# Run only on a disposable QEMU overlay with the read-only qualification disk.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
# Match the dashboard USB adapter, independent of UTM keyboard/tablet numbering.
fixture_hid(){
    local node device found=0 ready=0
    for node in /sys/class/hidraw/hidraw*; do
        [[ -e "$node" ]] || continue
        device=$(readlink -f "$node") || continue
        [[ $device == */dummy_hcd.*/* ]] || continue
        device=${device%/hidraw/*}
        device=${device%/*}
        device=${device%/*}
        [[ -r $device/idVendor && -r $device/idProduct && -r $device/serial ]] || continue
        [[ $(<"$device/idVendor") == 18d1 && $(<"$device/idProduct") == 0239 &&
           $(<"$device/serial") == FIDONT-VM-0001 ]] || continue
        found=$((found+1))
        [[ -c /dev/${node##*/} ]] && ready=$((ready+1))
    done
    case "$1" in
        ready) ((found==1 && ready==1)) ;;
        stopped) ((found==0)) ;;
        *) return 2 ;;
    esac
}
if [[ ${1:-} == probe-hid ]]; then fixture_hid "$2";exit;fi
mode=${1:-integrity}
case "$mode" in integrity|regression|full|negative|negversions|negaaguid|negraw|boot-save|boot-check) ;; *) exit 2;; esac
export FIDONT_SESSION=${2:?session UUID required} FIDONT_FIXTURE=1
[[ $FIDONT_SESSION =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]
dashboard=${FIDONT_DASHBOARD_JOB:-0}
runners="rust reference"
suffix=
case ${FIDONT_TEST_PROFILE:-factory} in
    current) [[ $dashboard == 1 ]]; suffix=" current";;
    factory) ;;
    *) exit 2;;
esac
unset FIDONT_EXPECTED_PROFILE
if [[ $mode == full ]]; then
    [[ $dashboard == 1 && $FIDONT_TEST_BUS == both ]]
fi
if [[ $dashboard == 1 ]]; then
    [[ $PWD == /usr/local/lib/fidont-tests && $mode != boot-* ]]
    [[ $(cat /run/fidont-dashboard-job) == "$mode $FIDONT_TEST_RUNNER $FIDONT_TEST_BUS $FIDONT_SESSION$suffix" ]]
    case "$FIDONT_TEST_RUNNER" in both) ;; rust|reference) runners=$FIDONT_TEST_RUNNER;; *) exit 2;; esac
    case "$FIDONT_TEST_BUS" in both|hid|ccid) ;; *) exit 2;; esac
    [[ ! -e /sys/kernel/config/usb_gadget/fidont && ! -e /dev/hidg0 ]]
    ! systemctl is-active --quiet fidont-pi || exit 1
else
unset FIDONT_TEST_BUS FIDONT_TEST_RUNNER FIDONT_DASHBOARD_JOB
test "$(findmnt -n -o LABEL -T "$PWD")" = FIDONT-TEST
source_dev=$(findmnt -n -o SOURCE -T "$PWD")
block=/sys/block/${source_dev##*/}
[[ $(cat "$block/serial") == FIDONT-TEST && $(cat "$block/ro") == 1 ]]
[[ $(ls /sys/class/net) == lo ]] || { echo "Offline guest required" >&2; exit 1; }

fi
sha256sum --check --status SHA256SUMS
state=/run/fidont-test
report=/run/fidont-qualification
mkdir -p "$report"
if [[ $dashboard == 1 ]]; then
    [[ /proc/self/fd/9 -ef /run/fidont-qualification.lock && /proc/self/fd/8 -ef /run/fidont-install.lock ]]
else
    exec 8>>/run/fidont-install.lock
    flock -n 8 || exit 1
    [[ ! -e /run/fidont-dashboard-job ]]
    exec 9>>/run/fidont-qualification.lock
    flock -n 9 || exit 1
fi
if [[ -e $state ]]; then
    echo failed > "$report/status"
    echo "Interrupted session. Discard overlay." >&2
    exit 1
fi
mkdir -m 700 "$state"
if [[ $dashboard == 1 && $mode == full ]]; then
    [[ $(findmnt -n -o FSTYPE -T "$state") == tmpfs ]]
    mount --bind "$state" "$state"
fi
if [[ $dashboard == 1 ]]; then echo "$FIDONT_SESSION" > "$state/dashboard-owner"; fi
if [[ $dashboard == 1 ]]; then
    printf '%s\n' "$FIDONT_SESSION" > "$report/console"
fi
echo "$FIDONT_SESSION" > "$report/session"
rm -f "$report"/{result.json,report.html,full.json,full-rust.json,full-reference.json,progress.json,pcsc.log,original.json,rust-life.json,reference-life.json}
echo running > "$report/status"
rm -f "$report/rust.json" "$report/reference.json"
gadget=$PWD/gadget.sh
mark(){
    echo "fidont-$FIDONT_SESSION $1" > /dev/kmsg
}
console_phase(){
    if [[ $dashboard == 1 ]]; then
        printf '%s runner %s %s\n' "$(date -u +%T.%3NZ)" "$1" "$2" >> "$report/console"
    fi
}
# A long profile run can rotate the kernel ring buffer many times.
# Keep the log private in the disposable directory and export only counts.
stdbuf -oL dmesg --follow > "$state/usb-kmsg" &
monitor=$!
mark start
# Disposable overlay only. Restarting export services would expose the test device.
verify_stopped(){
    local attempt
    for attempt in {1..50}; do
        if [[ ! -e /sys/kernel/config/usb_gadget/fidont && ! -e /dev/hidg0 ]] && fixture_hid stopped &&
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
    if (( result != 0 )); then console_phase "${phase:-fixture}" failed || :; fi
    set +e
    if [[ -n ${child:-} ]]; then kill "$child"; wait "$child"; fi
    if [[ -n ${pid:-} ]]; then kill "$pid"; wait "$pid"; fi
    if [[ -s "$state/before" ]]; then
        sha256sum -c --status "$state/before" || result=1
    else
        result=1
    fi
    mark teardown || result=1
    if [[ ${staged:-0} == 1 ]]; then
        "$gadget" stop || result=1
        verify_stopped || result=1
    fi
    daemon_errors=$(grep -Eic "error|panic|failed" "$state/daemon.log" 2>/dev/null || :)
    if (( result == 0 )); then
        printf 'daemon=stopped\ngadget=removed\nfunctionfs=unmounted\nstore=preserved\n' > "$report/cleanup.log" || result=1
    fi
    if [[ $dashboard == 1 && -f $state/events ]]; then
        cp "$state/events" "$report/events" || result=1
    fi
    if [[ $dashboard == 1 && -f $state/current ]]; then cp "$state/current" "$report/current" || result=1; fi
    mark end || result=1
    for attempt in {1..50}; do
        grep -Fq "fidont-$FIDONT_SESSION end" "$state/usb-kmsg" && break
        sleep .1
    done
    kill "$monitor" || result=1
    wait "$monitor" || :
    awk -v id="fidont-$FIDONT_SESSION" -f usb-events.awk "$state/usb-kmsg" > "$report/usb.log" || result=1
    if [[ $dashboard == 1 && $mode == full ]];then umount "$state" || result=1;fi
    rm -rf -- "$state" || result=1
    [[ ! -e $state ]] || result=1
    if (( result == 0 )); then echo temporary=removed >> "$report/cleanup.log" || result=1; fi
    if [[ $mode != boot-* && $dashboard != 1 ]]; then
        timeout 60 ./node report.cjs "$mode" "$result" || result=1
    fi
    if (( result )); then
        printf 'exit=%s\nphase=%s\ndaemon_errors=%s\n' "$result" "$phase" "${daemon_errors:-0}" > "$report/failure.txt"
        echo failed > "$report/status"
    else
        echo passed > "$report/status"
    fi
    exit "$result"
}
phase=preflight
trap cleanup EXIT
trap 'exit 1' TERM INT
if [[ $dashboard != 1 ]]; then
systemctl stop systemd-networkd-wait-online.service || :
for n in {1..100}; do
    [[ -s /var/lib/fidont/scp_keys.bin && ! -e /var/lib/fidont/store.initialize ]] && break
    sleep 1
done
[[ -s /var/lib/fidont/scp_keys.bin && ! -e /var/lib/fidont/store.initialize ]]
for n in {1..60};do systemctl is-active --quiet fidont-pi && break; sleep 1;done
systemctl is-active --quiet fidont-pi
timeout 90 ./node preflight.cjs > "$report/preflight.json"
mark teardown
systemctl stop virtualhere fidont-pi fidont-usb-gadget
else
    mark teardown
fi
if pgrep -x vhusbd || pgrep -x usbipd || pgrep -x fidont-pi; then exit 1; fi
sha256sum /var/lib/fidont/{scp_keys,store}.bin /etc/default/fidont-pi > "$state/before"
set -a
source /etc/default/fidont-pi
set +a
if [[ $dashboard == 1 ]]; then export FIDONT_CREDENTIAL_MANAGEMENT=full; fi
[[ $FIDONT_CREDENTIAL_MANAGEMENT == full ]]
staged=1
launch(){
    mark active
    ./fidont-pi --gadget-script "$gadget" --hid-device /dev/hidg0 --ccid-ffs-dir /dev/ffs-ccid \
       --store "$state/store.bin" --scp-keys "$state/scp_keys.bin" --http-addr 127.0.0.1:18088 \
       --up-mode auto --gpio-pin none --led-pin none >"$state/daemon.log" 2>&1 &
    pid=$!
    echo "$pid" > "$state/pid"
    for i in {1..100}; do
        kill -0 "$pid" || { tail -4 "$state/daemon.log" >&2;exit 1; }
        if fixture_hid ready && [[ ! -e $state/store.initialize ]]; then break; fi
        sleep .2
    done
    fixture_hid ready && [[ ! -e $state/store.initialize ]] || { echo "readiness timeout" >&2; exit 1; }
    for i in {1..100}; do
        if timeout 3 bash -c 'exec 3<>/dev/tcp/127.0.0.1/18088; printf "GET /api/status HTTP/1.0\r\n\r\n" >&3; cat <&3' 2>/dev/null | grep -F "200 OK" >/dev/null; then
            sleep 1
            return 0
        fi
        sleep .2
    done
    return 1
}
stop_candidate(){
    mark teardown
    kill "$pid"
    wait "$pid" || true
    unset pid
    "$gadget" stop
    verify_stopped
}
start_profile(){
    metadata=metadata.json
    if [[ $dashboard == 1 ]]; then
        policy=$(./node profiles.cjs policy)
        read -r minimum always <<< "$policy"
        ./fidont-test seed-policy "$minimum" "$always" > "$state/store.bin"
    else
        install -m 600 factory.bin "$state/store.bin"
    fi
    echo seeded > "$state/store.initialize"
    launch
    if [[ $dashboard == 1 ]]; then
        FIDONT_EXPECTED_PROFILE=$(./node profiles.cjs)
        export FIDONT_EXPECTED_PROFILE
        metadata="$state/expected.json"
    fi
}
run_group(){
    local name=$1
    phase=$name
    echo "$name" > "$report/phase"
    console_phase "$name" started
    shift
    local seconds=1500
    if [[ $name == full ]]; then seconds=7000; export FIDONT_FULL_SUITE=1; fi
    timeout "$seconds" ./node reference.cjs "$@" > "$report/$name.json" &
    child=$!
    while kill -0 "$child" 2>/dev/null; do
        if [[ -e $state/restart ]]; then
            access=$(cat "$state/restart")
            case "$access" in profile) [[ -n $suffix || $mode == full ]]; export FIDONT_CREDENTIAL_MANAGEMENT=full;; full|off|read-only) export FIDONT_CREDENTIAL_MANAGEMENT="$access";; *) exit 1;; esac
            stop_candidate
            "$gadget" local-test composite
            if [[ $access == profile ]]; then
                rm -f "$state"/{store.bin,scp_keys.bin,packed_attestation.json}
                start_profile
            else
                launch
            fi
            rm "$state/restart"
        fi
        sleep .25
    done
    local rc=0
    wait "$child" || rc=$?
    unset child
    ((rc==0)) || return "$rc"
    grep -q '"ok":true' "$report/$name.json"
    console_phase "$name" passed
}
if [[ $mode == boot-* ]]; then
    # Persist only the isolated seed across one reboot of the disposable overlay.
    saved=/var/lib/fidont-reboot-$FIDONT_SESSION
    phase=$mode
    if [[ $mode == boot-save ]]; then
        mkdir -m 700 "$saved"
        install -m 600 factory.bin "$state/store.bin"
        echo seeded > "$state/store.initialize"
    else
        [[ -d $saved && ! -L $saved ]]
        cp "$saved"/{store.bin,scp_keys.bin} "$state/"
        cp /run/fidont-public.json "$state/public.json"
    fi
    "$gadget" local-test composite
    launch
    timeout 300 ./node reference.cjs "$mode" metadata.json > "$report/$mode.json"
    stop_candidate
    if [[ $mode == boot-save ]]; then
        cp "$state"/{store.bin,scp_keys.bin} "$saved/"
        sync -f "$saved"
    else
        rm "$saved"/{store.bin,scp_keys.bin}
        rmdir "$saved"
    fi
    if [[ $mode == boot-save ]]; then exit 0; fi
    mode=regression
    rm -f "$state"/{scp_keys.bin,store.bin}
fi
if [[ $mode == neg* ]]; then
    [[ $dashboard == 1 ]]
    export FIDONT_NEGATIVE_FIXTURE=1
    buses="hid ccid"
    if [[ $FIDONT_TEST_BUS != both ]]; then buses=$FIDONT_TEST_BUS; fi
    faults="versions aaguid raw"
    if [[ $mode != negative ]]; then faults=${mode#neg}; fi
    : > "$report/negative"
    for runner in $runners; do
        for bus in $buses; do
            for fault in $faults; do
                "$gadget" local-test composite
                start_profile
                for attempt in baseline injected automatic repeat repeated clear restart; do
                    if [[ $attempt == restart ]]; then
                        stop_candidate
                        "$gadget" local-test composite
                        launch
                    fi
                    phase="$runner $bus $fault $attempt"
                    echo "$phase" > "$report/phase"
                    console_phase "$runner" "$bus $fault $attempt"
                    result=$(timeout 120 ./node dashboard.cjs negative-step "$runner" "$bus" "$fault" "$attempt" "$metadata")
                    if [[ $result == blocked ]]; then console_phase "$runner" "$bus $fault blocked"; break; fi
                done
                stop_candidate
                rm -f "$state"/{pid,scp_keys.bin,store.bin,packed_attestation.json,negative-pin}
            done
        done
    done
    exit 0
fi

for runner in $runners; do
    phase=$runner
    echo "$runner" > "$report/phase"
    console_phase "$runner" started
    "$gadget" local-test composite
    # Prevalidated release seed supplied on the read-only disk, never the active store.
    start_profile
    # HTTP supplies dashboard status, dynamic metadata and UI-only management actions.
    timeout 10 bash -c 'exec 3<>/dev/tcp/127.0.0.1/18088; printf "GET /api/qualification HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n" >&3; cat <&3' | grep -F '"state":"running"' >/dev/null
    timeout 20 bash -c 'exec 3<>/dev/tcp/127.0.0.1/18088; printf "GET /api/fixture/live-info HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n" >&3; cat <&3' | sed '1,/^\r$/d' > "$state/live.json"
    if [[ $mode == full ]]; then
        export FIDONT_FULL_RUNNER="$runner"
        run_group full full "$metadata"
        cp "$report/full.json" "$report/full-$runner.json"
        stop_candidate
        rm -f "$state"/{store.bin,scp_keys.bin,packed_attestation.json}
        continue
    fi
    if [[ "$runner" == rust ]]; then
        timeout 300 ./fidont-test "$mode" > "$report/rust.json"
        if [[ -f reference.cjs ]]; then
            timeout 120 ./node reference.cjs check-rust "$metadata"
        else
            [[ $dashboard == 1 && $runners == rust && $mode != full && ! -e suite.json ]]
            ./node -e 'const assert=require("node:assert/strict"),d=require("./dashboard.cjs");
              assert(require("./build.json").rust_only);
              const r=require("/run/fidont-qualification/rust.json");
              const p=require("/run/fidont-test/policy.json");
              assert.equal(p.digest,process.env.FIDONT_CONFIG_DIGEST);
              assert.equal(r.configurationDigest,p.digest);
              assert.equal(r.profile,process.env.FIDONT_TEST_PROFILE);
              assert.equal(r.session,process.env.FIDONT_SESSION);
              assert.equal(r.ok,true);
              assert.deepEqual(r.cases,d.cases(process.env.FIDONT_TEST_BUS,r.mode,p));'
        fi
    else
        timeout 360 ./node reference.cjs "$mode" "$metadata" > "$report/reference.json"
    fi
    grep -q '"ok":true' "$report/$runner.json"
    console_phase "$runner" passed
    cat "$report/$runner.json"
    if [[ -f reference.cjs && $mode == regression && ${FIDONT_TEST_BUS:-both} == both ]] &&
        ./node -e 'const i=require(process.argv[1]).authenticatorGetInfo;process.exitCode=i.options.alwaysUv||!i.algorithms.some(x=>x.alg===-7)?1:0' "$(realpath "$metadata")"; then
        run_group "$runner-life" lifecycle "$metadata" "$runner"
        if [[ $runner == reference ]]; then run_group original original "$metadata"; fi
    fi
    # PC/SC claims the CCID interface. Only try it after all direct USB exchanges.
    if [[ $dashboard != 1 && $runner == reference ]] && command -v fidont-ccid-client >/dev/null && command -v pcscd >/dev/null; then
        timeout 45 fidont-ccid-client --reader FIDOnt --suite cleartext --cmd get-info > "$report/pcsc.log"
        grep -q 'AuthenticatorGetInfo OK' "$report/pcsc.log"
    fi
    stop_candidate
    rm -f "$state"/{pid,scp_keys.bin,store.bin}
done
