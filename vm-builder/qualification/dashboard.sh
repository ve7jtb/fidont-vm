#!/bin/bash
# Private VM image only. Never copy the installed store into the fixture.
set -euo pipefail
cd /usr/local/lib/fidont-tests
umask 077
job=/run/fidont-dashboard-job
report=/run/fidont-qualification
saved=/run/fidont-dashboard-restore
result=/run/fidont-dashboard-result
if [[ $1 == restore ]]; then
    # systemd calls this even after timeout, signal or failed startup.
    set +e
    ok=1
    if [[ -f $saved ]]; then
        ./gadget.sh stop || ok=0
        sha256sum --check --status "$saved" || ok=0
        if [[ -e $saved.vh ]]; then systemctl start virtualhere || ok=0; fi
        systemctl start fidont-usb-gadget fidont-pi || ok=0
        timeout 100 ./node dashboard.cjs health || ok=0
        sha256sum --check --status "$saved" || ok=0
    else
        ok=0
    fi
    ./node dashboard.cjs finish "$ok" || echo '{"state":"failed","phase":"Report unavailable"}' > "$result"
    rm -f "$saved" "$saved.vh" "$saved.tmp" "$saved.ready" "$saved.session" "$job"
    [[ $ok == 1 ]]
    exit $?
fi
[[ $1 == run ]]
read -r mode runner bus extra < "$job"
[[ -z $extra && $mode =~ ^(integrity|regression)$ && $runner =~ ^(both|rust|reference)$ && $bus =~ ^(both|hid|ccid)$ ]]
sha256sum -c --status SHA256SUMS
exec 8>/run/fidont-dashboard.lock
flock -n 8
[[ ! -e $saved && ! -e /run/fidont-test && ! -e /var/lib/fidont/store.initialize ]]
[[ $(cat /run/fidont-usb-mode) == virtualhere && $(cat /run/fidont-usb-profile) == composite ]]
systemctl is-active --quiet fidont-usb-gadget
./node dashboard.cjs check
if systemctl is-active --quiet virtualhere; then touch "$saved.vh"; fi
# Record the restoration obligation before making any changes.
files=(/var/lib/fidont/store.bin /var/lib/fidont/scp_keys.bin /etc/default/fidont-pi)
if [[ -e /var/lib/fidont/packed_attestation.json ]]; then files+=(/var/lib/fidont/packed_attestation.json); fi
sha256sum "${files[@]}" > "$saved.tmp"
mv "$saved.tmp" "$saved"
systemctl stop virtualhere fidont-pi fidont-usb-gadget
# Use the quiesced snapshot in case a request completed during shutdown.
sha256sum "${files[@]}" > "$saved.tmp"
mv "$saved.tmp" "$saved"
mkdir -p "$report"
rm -f "$report"/{events,phase,failure.txt}
export FIDONT_TEST_BUS=$bus FIDONT_TEST_RUNNER=$runner FIDONT_DASHBOARD_JOB=1
session=$(cat /proc/sys/kernel/random/uuid)
echo "$session" > "$saved.session"
./node dashboard.cjs serve &
server=$!
trap 'kill "$server" 2>/dev/null || :; wait "$server" || :' EXIT
for i in {1..200}; do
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
