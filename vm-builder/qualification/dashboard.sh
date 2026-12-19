#!/bin/bash
# VM images only. Never copy the installed store into the fixture.
set -euo pipefail
cd /usr/local/lib/fidont-tests
umask 077
job=/run/fidont-dashboard-job
report=/run/fidont-qualification
saved=/run/fidont-dashboard-restore
result=/run/fidont-dashboard-result
read -r mode runner bus session profile extra < "$job"
[[ $session =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]
if [[ $1 == restore ]]; then
    # systemd calls this even after timeout, signal or failed startup.
    set +e
    ok=1
    if [[ -f $saved && $(cat "$saved.session" 2>/dev/null) == "$session" ]]; then
        # After a kill the private namespace has gone away, but configfs
        # and temporary files can outlive the worker. Never remove unknown state.
        if ! systemctl is-active --quiet fidont-pi; then
            systemctl stop fidont-usb-gadget || ok=0
            if ! pgrep -x fidont-pi >/dev/null; then
                ./gadget.sh stop || ok=0
                tmp=/run/fidont-test
                if [[ -d $tmp && ! -L $tmp && $(cat "$tmp/dashboard-owner" 2>/dev/null) == "$session" ]]; then
                    rm -rf --one-file-system -- "$tmp" || ok=0
                fi
            else
                ok=0
            fi
        fi
        [[ ! -e /run/fidont-test ]] || ok=0
        sha256sum --check --status "$saved" || ok=0
        if [[ -e $saved.vh ]]; then systemctl start virtualhere || ok=0; fi
        systemctl start fidont-usb-gadget fidont-pi || ok=0
        timeout 100 ./node dashboard.cjs health || ok=0
        ./gadget.sh verify-mode virtualhere composite || ok=0
        # configfs reports a synthetic stat size. Compare the actual nonempty names.
        bound=$(cat /sys/kernel/config/usb_gadget/fidont/UDC) || ok=0
        [[ -n $bound && $bound == "$(cat "$saved.udc")" ]] || ok=0
        [[ -e /dev/ffs-ccid/ep0 && -e /dev/ffs-ccid/ep1 && -e /dev/hidg0 ]] || ok=0
        sha256sum --check --status "$saved" || ok=0
    else
        ok=0
    fi
    ./node dashboard.cjs finish "$ok" || echo '{"state":"failed","phase":"Report unavailable"}' > "$result"
    if [[ $(cat "$saved.session" 2>/dev/null) == "$session" ]]; then
        if [[ $ok == 0 && -f $saved ]]; then
            cp "$saved" "$saved.failed-$session"
        fi
        rm -f "$saved" "$saved.vh" "$saved.tmp" "$saved.ready" "$saved.session" "$saved.udc" "$saved.started" "$saved.cancel"
    fi
    rm -f "$saved.revision" "$saved.profile" "$job"
    [[ $ok == 1 ]]
    exit $?
fi
[[ $1 == run ]]
[[ -z $profile || $profile == current ]]
[[ -z $extra && $mode =~ ^(integrity|regression|full|negative|negversions|negaaguid|negraw)$ && $runner =~ ^(both|rust|reference)$ && $bus =~ ^(both|hid|ccid)$ ]]
[[ $mode != neg* || -z $profile ]]
[[ $mode != full || $bus == both ]]
sha256sum -c --status SHA256SUMS
if [[ ! -f reference.cjs ]]; then
    [[ $runner == rust && $mode != full && ! -e suite.json ]]
fi
exec 8>>/run/fidont-install.lock
flock -n 8
exec 9>>/run/fidont-qualification.lock
flock -n 9
[[ ! -e $saved && ! -e /run/fidont-test && ! -e /var/lib/fidont/store.initialize ]]
[[ $(cat /run/fidont-usb-mode) == virtualhere && $(cat /run/fidont-usb-profile) == composite ]]
systemctl is-active --quiet fidont-usb-gadget
# A CTAP command may still complete while the HTTP snapshot is read.
# Bind the captured policy to the exact revision that survives shutdown.
revision(){
    sha256sum /var/lib/fidont/{store,scp_keys}.bin /etc/default/fidont-pi
    if [[ -f /var/lib/fidont/packed_attestation.json ]]; then sha256sum /var/lib/fidont/packed_attestation.json; fi
}
if [[ $profile == current ]]; then revision > "$saved.revision"; fi
timeout 75 ./node dashboard.cjs check
./gadget.sh verify-mode virtualhere composite
cat /sys/kernel/config/usb_gadget/fidont/UDC > "$saved.udc"
if systemctl is-active --quiet virtualhere; then touch "$saved.vh"; fi
echo "$session" > "$saved.session"
date +%s > "$saved.started"
# Record the restoration obligation before making any changes.
files=(/var/lib/fidont/store.bin /var/lib/fidont/scp_keys.bin /etc/default/fidont-pi)
if [[ -e /var/lib/fidont/packed_attestation.json ]]; then files+=(/var/lib/fidont/packed_attestation.json); fi
sha256sum "${files[@]}" > "$saved.tmp"
mv "$saved.tmp" "$saved"
systemctl stop virtualhere fidont-pi fidont-usb-gadget
# Use the quiesced snapshot in case a request completed during shutdown.
sha256sum "${files[@]}" > "$saved.tmp"
mv "$saved.tmp" "$saved"
if [[ $profile == current ]]; then revision | cmp - "$saved.revision"; fi
mkdir -p "$report"
rm -f "$report"/{events,phase,failure.txt,current}
export FIDONT_CONFIG_DIGEST=$(./node -e 'console.log(JSON.parse(require("fs").readFileSync("/run/fidont-dashboard-restore.profile")).digest)')
[[ $FIDONT_CONFIG_DIGEST =~ ^[0-9a-f]{64}$ ]]
export FIDONT_TEST_PROFILE=${profile:-factory}
export FIDONT_TEST_BUS=$bus FIDONT_TEST_RUNNER=$runner FIDONT_DASHBOARD_JOB=1

./node dashboard.cjs serve &
server=$!
trap 'kill "$server" 2>/dev/null || :; wait "$server" || :' EXIT
for i in {1..450}; do
    kill -0 "$server"
    [[ -e $saved.ready ]] && break
    sleep .1
done
[[ -e $saved.ready ]]
# No traffic from the candidate or runners can leave their loopback network.
unshare --net --mount --propagation private bash -ec '
    ip link set lo up
    mount -t sysfs sysfs /sys
    mount -t configfs configfs /sys/kernel/config
    mount --bind /var/lib/fidont /var/lib/fidont
    mount -o remount,bind,ro /var/lib/fidont
    exec ./fixture.sh "$@"
' dashboard "$mode" "$session"
kill -0 "$server"
