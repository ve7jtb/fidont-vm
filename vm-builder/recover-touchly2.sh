#!/usr/bin/env bash
# Explicit post-qualification recovery. Never use during authentication.
set -euo pipefail
baseline=${1:?Expected pre-test composite log}
key=${2:?Expected SSH identity file}
test -s "$baseline" && test -r "$key" || exit 1
grep -qx 'Restored HID and CCID GetInfo agree' "$baseline"
checker="$(dirname "$0")/test_hardware.py"
logs=$(mktemp -d "${TMPDIR:-/tmp}/fidont-recovery.XXXXXXXX")
echo "Host evidence: $logs"
check_pair() {
  local i
  for i in 1 2; do
    if ! python3 "$checker" touchly2 --check-composite >"$logs/$1-$i.out" 2>"$logs/$1-$i.err"; then
      cat "$logs/$1-$i.err" >&2
      grep -Eq '^OSError: Failed (reading a response|to write report to device)' "$logs/$1-$i.err" || return 2
      return 1
    fi
    cmp "$baseline" "$logs/$1-$i.out" || return 2
  done
}
if check_pair initial; then echo 'Two baseline matches; no restart'; exit 0
else rc=$?; [[ $rc == 1 ]] || exit "$rc"; fi
reset_usb() {
ssh -4 -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -i "$key" touchly2.local bash -se -- "$1" <<'REMOTE'
set -euo pipefail
sudo -n touch /run/fidont-install.lock
exec 8</run/fidont-install.lock
flock -n 8
test ! -e /run/fidont-dashboard-job
test ! -e /run/fidont-test
test "$(cat /run/fidont-usb-mode)" = gadget
test "$(cat /run/fidont-usb-profile)" = composite
systemctl is-active --quiet fidont-pi
curl -fsS --max-time 5 localhost:8080/api/status | python3 -c 'import json,sys;sys.exit(json.load(sys.stdin)["waiting_for_up"] is not False)'
if [[ $1 == rebind ]]; then
  # A failed rebind may leave USB detached. Restore it under this lock.
  if sudo -n /usr/local/bin/fidont-usb-gadget.sh power-cycle; then
    sleep 5
    systemctl is-active --quiet fidont-pi
    exit 0
  fi
  echo "Rebind failed; restoring service" >&2
  fallback=1
fi
trap 'sudo -n systemctl start fidont-pi' EXIT
sudo -n systemctl stop fidont-pi
sleep 2
sudo -n systemctl restart fidont-usb-gadget
sleep 2
sudo -n systemctl start fidont-pi
trap - EXIT
sleep 6
systemctl is-active --quiet fidont-pi
if [[ ${fallback:-0} == 1 ]]; then exit 42; fi
REMOTE
}
echo 'HID transport failure; attempting controller rebind' >&2
if reset_usb rebind; then
  if check_pair rebound; then echo 'Recovered after rebind; two baseline matches'; exit 0
  else rc=$?; [[ $rc == 1 ]] || exit "$rc"; fi
  echo 'Persistent HID timeout; attempting one ordered restart' >&2
  reset_usb restart
else
  rc=$?
  [[ $rc == 42 ]] || exit "$rc"
fi
check_pair recovered
echo 'Recovered after restart; two baseline matches'
