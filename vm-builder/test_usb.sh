#!/usr/bin/env bash
set -euo pipefail
script="$(dirname "$0")/../pi-runner/scripts/fidont-usb-gadget.sh"
bash -n "$script"
# Load function definitions only. Never load host configuration or run the CLI.
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
sed -n '/^loopback_port() {/,/^ensure_vh_config() {/p' "$script" | sed '$d' > "$tmp/functions"
source "$tmp/functions"
LOOPBACK_RECORD="$tmp/loopback"
TARGET_UDC_FILE="$tmp/target"
USBIP_PID="$tmp/pid"
echo usbip-vudc.0 > "$TARGET_UDC_FILE"
usbip() {
  case "$1" in
    port)
      if [[ -f "$tmp/delay" ]]; then
        cat "$tmp/ports" | grep -v '127.0.0.1:3240/usbip-vudc.0'
        [[ -f "$tmp/freeze" ]] || rm -f "$tmp/delay"
      else
        cat "$tmp/ports"
      fi ;;
    attach) [[ "$*" == "attach -r 127.0.0.1 -d usbip-vudc.0" ]]; touch "$tmp/delay" ;;
    detach) echo "$*" >> "$tmp/log" ;;
    *) exit 1 ;;
  esac
}
kill() { echo "unexpected kill" >&2; exit 1; }
echo 99999999 > "$USBIP_PID"
stop_owned_usbipd
cat > "$tmp/ports" <<'PORTS'
Port 00: <Port in Use>
    1-1 -> usbip://192.0.2.1:3240/usbip-vudc.0
Port 01: <Port in Use>
    1-2 -> usbip://127.0.0.1:3240/usbip-vudc.0
Port 02: <Port in Use>
    1-3 -> usbip://127.0.0.1:3240/usbip-vudc.1
PORTS
detach_vhci_loopback
echo '00 usbip-vudc.0' > "$LOOPBACK_RECORD"
detach_vhci_loopback
[[ ! -e "$tmp/log" ]]
touch "$tmp/delay"
attach_loopback usbip-vudc.0
detach_vhci_loopback
detach_vhci_loopback
[[ "$(cat "$tmp/log")" == 'detach -p 01' ]]
(
  echo '01 usbip-vudc.0' > "$LOOPBACK_RECORD"
  loopback_port() { return 1; }
  if detach_vhci_loopback 2>/dev/null; then exit 1; fi
  [[ -s "$LOOPBACK_RECORD" ]]
  loopback_port() { printf '01\n02\n'; }
  if detach_vhci_loopback 2>/dev/null; then exit 1; fi
  [[ -s "$LOOPBACK_RECORD" ]]
  loopback_port() { :; }
  detach_vhci_loopback
  [[ ! -e "$LOOPBACK_RECORD" ]]
  loopback_port() { echo 01; }
  detach_vhci_loopback
  [[ "$(wc -l < "$tmp/log")" -eq 1 ]]
)
echo "USB/IP ownership checks passed"

GADGET_DIR="$tmp/gadget"
find_hardware_udc() { echo dwc2; }
[[ "$(recover_mode)" == stopped ]]
mkdir "$GADGET_DIR"
if recover_mode 2>/dev/null; then exit 1; fi
: > "$GADGET_DIR/UDC"
[[ "$(recover_mode)" == stopped ]]
echo dwc2 > "$GADGET_DIR/UDC"
[[ "$(recover_mode)" == gadget ]]
echo dummy_udc.0 > "$GADGET_DIR/UDC"
[[ "$(recover_mode)" == virtualhere ]]
echo usbip-vudc.0 > "$GADGET_DIR/UDC"
NEED_EXPORT_FILE="$tmp/export"
NEED_LOOPBACK_FILE="$tmp/loop"
if recover_mode 2>/dev/null; then exit 1; fi
echo true > "$NEED_EXPORT_FILE"
echo false > "$NEED_LOOPBACK_FILE"
usbipd_is_running() { return 0; }
[[ "$(recover_mode)" == usbip ]]
touch "$tmp/delay"
attach_loopback usbip-vudc.0
[[ "$(recover_mode)" == virtualhere ]]
echo "USB recovery checks passed"

unbind_udc
[[ "$(recover_mode)" == stopped ]]
unbind_udc
echo "USB unbind checks passed"

sleep() { :; }
touch "$tmp/delay" "$tmp/freeze"
if attach_loopback usbip-vudc.0 2>/dev/null; then exit 1; fi
[[ -e "$LOOPBACK_RECORD.pending" ]]
rm -f "$tmp/freeze" "$tmp/delay"
detach_vhci_loopback
[[ ! -e "$LOOPBACK_RECORD.pending" ]]
[[ "$(wc -l < "$tmp/log")" -eq 3 ]]
if attach_loopback usbip-vudc.0; then exit 1; fi

sed -n '/^set_profile() {/,/^}/p' "$script" > "$tmp/profile-fn"
source "$tmp/profile-fn"
PROFILE_FILE="$tmp/profile"
STATE_FILE="$tmp/missing-mode"
start_mode() { echo "$1" > "$tmp/mode"; echo "$2" > "$PROFILE_FILE"; }
echo dwc2 > "$GADGET_DIR/UDC"
set_profile hid
[[ "$(cat "$tmp/mode")" == gadget ]]
: > "$GADGET_DIR/UDC"
set_profile composite gadget
[[ "$(cat "$tmp/mode")" == gadget ]]
if set_profile hid 2>/dev/null; then exit 1; fi
[[ "$(cat "$PROFILE_FILE")" == composite ]]

sed -n '/^vh_unit() {/,/^usbip_stop() {/p' "$script" | sed '$d' > "$tmp/daemons"
source "$tmp/daemons"
VH_BIN=/example/vhusbd
VH_CFG=/example/fidont.ini
systemctl() {
  case "$1" in
    show)
      if [[ "$2" == virtualhere-fidont.service && -e "$tmp/unit" ]]; then
        echo "{ path=$VH_BIN ; argv[]=$VH_BIN -c $VH_CFG ; }"
      else
        echo "Unrelated service"
      fi ;;
    stop) echo "$2" >> "$tmp/stopped" ;;
    *) exit 1 ;;
  esac
}
vh_is_running() { return 1; }
vh_stop
[[ ! -e "$tmp/stopped" ]]
touch "$tmp/unit"
vh_stop
[[ "$(cat "$tmp/stopped")" == virtualhere-fidont.service ]]
usbipd_is_running() { return 1; }
modprobe() { :; }
pgrep() { return 0; }
usbipd() { exit 1; }
if usbip_start 2>/dev/null; then exit 1; fi
echo "USB delayed enumeration, transport and service ownership checks passed"

(
  echo usbip-vudc.0 > "$LOOPBACK_RECORD.pending"
  loopback_port() { return 1; }
  if detach_vhci_loopback 2>/dev/null; then exit 1; fi
  [[ -f "$LOOPBACK_RECORD.pending" ]]
  loopback_port() { :; }
  detach_vhci_loopback
  detach_vhci_loopback
  [[ ! -e "$LOOPBACK_RECORD.pending" ]]
)
(
  sed -n '/^resolve_transport() {/,/^}/p; /^start_mode() {/,/^}/p' "$script" > "$tmp/start"
  source "$tmp/start"
  get_active_profile() { echo hid; }
  ensure_configfs() { :; }
  teardown_gadget() { :; }
  vh_start() { :; }
  modprobe() { :; }
  find_virtual_udc() { echo usbip-vudc.0; }
  create_gadget() { :; }
  bind_udc_now() { :; }
  profile_has_ccid() { return 1; }
  VH_BIN=/usr/bin/true
  usbip() { :; }
  usbipd() { :; }
  find_hardware_udc() { return 1; }
  teardown_gadget() { touch "$tmp/disconnected"; }
  if (start_mode gadget ccid) 2>/dev/null; then exit 1; fi
  [[ ! -e "$tmp/disconnected" ]]
  start_mode virtualhere
  [[ "$(cat "$NEED_LOOPBACK_FILE")" == true && "$(cat "$NEED_EXPORT_FILE")" == false ]]
)
echo "USB/IP stale pending and VirtualHere fallback checks passed"

(
  sed -n '/^power_cycle() {/,/^}/p' "$script" > "$tmp/cycle"
  source "$tmp/cycle"
  STATE_FILE="$tmp/absent"
  echo usbip-vudc.0 > "$GADGET_DIR/UDC"
  echo true > "$NEED_EXPORT_FILE"
  echo false > "$NEED_LOOPBACK_FILE"
  get_active_profile() { echo hid; }
  profile_has_ccid() { return 1; }
  profile_has_hid() { return 0; }
  usbip_start() { :; }
  usbipd_is_running() { return 0; }
  attach_loopback() { exit 1; }
  wait_for_hidg0() { return 1; }
  if power_cycle; then exit 1; fi
  [[ "$(cat "$STATE_FILE")" == usbip ]]
  wait_for_hidg0() { :; }
  bash() { [[ "$*" == "$0 verify-mode usbip hid" ]]; }
  power_cycle
  echo false > "$NEED_EXPORT_FILE"
  if power_cycle 2>/dev/null; then exit 1; fi
  [[ "$(cat "$GADGET_DIR/UDC")" == usbip-vudc.0 ]]
)
echo "Power-cycle recovery and readiness checks passed"

(
  source "$(dirname "$0")/../pi-runner/scripts/deploy.sh"
  for transport in gadget usbip virtualhere; do require_active_usb "$transport"; done
  for transport in stopped stop unknown ""; do
    if require_active_usb "$transport" 2>/dev/null; then exit 1; fi
  done
)

(
  source "$(dirname "$0")/../pi-runner/scripts/deploy.sh"
  systemctl() { return 1; }
  sudo() { exit 99; }
  if deploy_candidate /usr/bin/true /usr/bin/true 2>/dev/null; then exit 1; fi
)

(
  # Reproduce a cold start with the driver available and no FFS instances.
  sed -n '/^ensure_configfs() {/,/^}/p' "$script" |
    sed "s|/sys/kernel/config/usb_gadget|$tmp/config|g; s|/sys/module/usb_f_fs|$tmp/no-driver|g" > "$tmp/preflight"
  source "$tmp/preflight"
  mkdir "$tmp/config"
  FFS_DIR="$tmp/ffs"
  profile_has_ccid() { return 0; }
  profile_has_hid() { return 1; }
  grep() { [[ "$*" == *configfs* ]]; }
  mountpoint() { return 1; }
  modprobe() { return 0; }
  ensure_configfs ccid
  modprobe() { [[ "$1" != usb_f_fs ]]; }
  if ensure_configfs ccid; then exit 1; fi
)
echo "Cold FunctionFS startup and missing-driver checks passed"

# Mode startup must honor configured profile even when /run is stale.
sed -n '/^get_active_profile() {/,/^}/p; /^CMD=/,$p' "$script" > "$tmp/cli"
PROFILE_FILE="$tmp/profile"
echo hid > "$PROFILE_FILE"
FIDONT_USB_PROFILE=composite
require_root() { :; }
start_mode() {
  [[ "$1" == gadget && "$2" == composite && "$(get_active_profile)" == hid ]]
}
source "$tmp/cli" gadget

# Drive the deployment shell through failed health verification. Mock every
# privileged operation and record its order without touching the host.
for fail in health recovery; do
  if (
    source "$(dirname "$0")/../pi-runner/scripts/deploy.sh"
    EXPECTED_VERSION=new
    EXPECTED_FIDONT_COMMIT=next
    EXPECTED_OPENSK_COMMIT=next
    EXPECTED_RUST_TOOLCHAIN=test
    GADGET_SH="$script"
    resolve_http_base() { echo "http://fixture.invalid"; }
    curl() { echo '{"version":"old","build":{"fidont_commit":"old","opensk_commit":"old"}}'; }
    systemctl() { [[ "$1" == is-active ]]; }
    verify_service_health() { echo "verify $1"; [[ "$1" == old ]]; }
    sudo() {
      case "$1" in
        cat) echo gadget ;;
        test) return 1 ;;
        chmod|install) return 0 ;;
        systemctl) echo "$2" ;;
        python3)
          echo "$4"
          [[ "$4" != recover || "$fail" != recovery ]] ;;
        *) exit 99 ;;
      esac
    }
    deploy_candidate /usr/bin/true /usr/bin/true
  ) >"$tmp/$fail" 2>&1; then
    echo "Unexpected success after failed health check" >&2
    exit 1
  fi
  grep -qx 'verify new' "$tmp/$fail"
  grep -qx 'recover' "$tmp/$fail"
done
grep -q 'ROLLBACK VERIFIED' "$tmp/health"
grep -q 'Recovery stopped' "$tmp/recovery"
[[ "$(grep -cx restart "$tmp/health")" == 2 ]]
[[ "$(grep -cx restart "$tmp/recovery")" == 1 ]]
echo "Failed candidate health and rollback refusal checks passed"
