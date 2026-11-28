#!/usr/bin/env bash
# Manage the Linux configfs USB HID FIDO2/CTAPHID gadget + VirtualHere & USB/IP daemons for FIDOn't.
#
# Modes:
#   virtualhere    Export /dev/hidg0 over VirtualHere (:7575) via dummy_hcd or usbip-vudc -> vhci-hcd loopback.
#   usbip          Export /dev/hidg0 directly over raw USB/IP (:3240) via usbip-vudc + usbipd --device.
#   gadget         Bind /dev/hidg0 to hardware USB-C UDC (dwc2 on Pi 4/5/Zero/3A+) for direct cable to host.
#   stop           Tear down loopback, usbipd, and configfs gadget.
#   power-cycle    Unbind and rebind the currently active UDC.
#   status         Print active mode, UDC, /dev/hidg0, VirtualHere, and USB/IP state.
#
# Daemon Controls:
#   vh-start | vh-stop | vh-restart
#   usbip-start | usbip-stop | usbip-restart

set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"

# Load /etc/default/fidont-pi if present and variables aren't already set in env
if [[ -f /etc/default/fidont-pi ]]; then
  # shellcheck disable=SC1091
  set -a
  . /etc/default/fidont-pi
  set +a
fi

GADGET_NAME="${FIDONT_GADGET_NAME:-fidont}"
GADGET_DIR="/sys/kernel/config/usb_gadget/${GADGET_NAME}"
STATE_FILE="/run/fidont-usb-mode"

USB_VID="${FIDONT_USB_VID:-0x18d1}"
USB_PID="${FIDONT_USB_PID:-0x0239}"
USB_BCD_DEVICE="${FIDONT_USB_BCD_DEVICE:-0x0100}"
HOST_SHORT="$(hostname -s 2>/dev/null || echo 'utm')"
USB_SERIAL="${FIDONT_USB_SERIAL:-FIDONT-${HOST_SHORT^^}-0001}"
USB_MANUFACTURER="${FIDONT_USB_MANUFACTURER:-FIDOnt OpenSK}"
USB_PRODUCT="${FIDONT_USB_PRODUCT:-Wasefire FIDOnt (${HOST_SHORT})}"

if [[ -n "${FIDONT_VH_BIN:-}" ]]; then
  VH_BIN="$FIDONT_VH_BIN"
elif [[ -x /usr/local/sbin/vhusbd ]]; then
  VH_BIN="/usr/local/sbin/vhusbd"
elif [[ "$(uname -m)" == "x86_64" && -x /usr/local/sbin/vhusbdx86_64 ]]; then
  VH_BIN="/usr/local/sbin/vhusbdx86_64"
else
  VH_BIN="/usr/local/sbin/vhusbdarm64"
fi
VH_CFG="${FIDONT_VH_CFG:-/usr/local/etc/virtualhere/config.ini}"
if [[ ! -f "$VH_CFG" && -f /usr/local/etc/virtualhere/fidont-config.ini ]]; then
  VH_CFG="/usr/local/etc/virtualhere/fidont-config.ini"
fi

# Standard 34-byte FIDO2 / CTAPHID report descriptor (Usage Page 0xF1D0, 64-byte IN/OUT)
write_report_desc() {
  printf '\x06\xd0\xf1\x09\x01\xa1\x01\x09\x20\x15\x00\x26\xff\x00\x75\x08\x95\x40\x81\x02\x09\x21\x15\x00\x26\xff\x00\x75\x08\x95\x40\x91\x02\xc0' > "$1"
}

require_root() {
  if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
    echo "Error: $0 must be run as root (try sudo $0 $*)" >&2
    exit 1
  fi
}

ensure_configfs() {
  modprobe libcomposite 2>/dev/null || true
  modprobe usb_f_hid 2>/dev/null || true
  if ! grep -qs " /sys/kernel/config configfs " /proc/mounts; then
    mount -t configfs none /sys/kernel/config 2>/dev/null || true
  fi
}

find_hardware_udc() {
  for udc_path in /sys/class/udc/*; do
    [[ -e "$udc_path" ]] || continue
    local name
    name="$(basename "$udc_path")"
    if [[ "$name" != dummy_udc* && "$name" != usbip-vudc* ]]; then
      echo "$name"
      return 0
    fi
  done
  return 1
}

find_virtual_udc() {
  for udc_path in /sys/class/udc/dummy_udc* /sys/class/udc/usbip-vudc*; do
    [[ -e "$udc_path" ]] || continue
    basename "$udc_path"
    return 0
  done
}

find_usbip_vudc() {
  for udc_path in /sys/class/udc/usbip-vudc*; do
    [[ -e "$udc_path" ]] || continue
    basename "$udc_path"
    return 0
  done
  return 1
}

detach_vhci_loopback() {
  if command -v usbip >/dev/null 2>&1; then
    { usbip port 2>/dev/null || true; } | awk '/^Port [0-9]+:/{gsub(":","",$2); print $2}' | while read -r p; do
      usbip detach -p "$p" >/dev/null 2>&1 || true
    done
  fi
}

ensure_vh_config() {
  if [[ ! -f "$VH_CFG" ]]; then
    mkdir -p "$(dirname "$VH_CFG")"
    cat > "$VH_CFG" <<EOF
ServerName=FIDOnt (${HOST_SHORT})
AllowedDevices=18d1
UseAVAHI=1
EOF
  fi
}

vh_is_running() {
  pgrep -f "vhusbd" >/dev/null 2>&1
}

usbipd_is_running() {
  pgrep -f "usbipd" >/dev/null 2>&1
}

vh_start() {
  if vh_is_running; then
    echo "VirtualHere server already running."
    return 0
  fi
  ensure_vh_config
  if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files 2>/dev/null | grep -q '^virtualhere\.service'; then
    systemctl start virtualhere.service
  elif command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files 2>/dev/null | grep -q '^virtualhere-fidont\.service'; then
    systemctl start virtualhere-fidont.service
  elif command -v rc-service >/dev/null 2>&1 && [[ -x /etc/init.d/virtualhere ]]; then
    rc-service virtualhere start
  elif [[ -x "$VH_BIN" ]]; then
    "$VH_BIN" -b -c "$VH_CFG"
  else
    echo "Error: VirtualHere binary not found at $VH_BIN" >&2
    return 1
  fi
  sleep 0.6
  echo "VirtualHere server started on TCP :7575."
}

vh_stop() {
  if command -v systemctl >/dev/null 2>&1; then
    systemctl stop virtualhere.service 2>/dev/null || true
    systemctl stop virtualhere-fidont.service 2>/dev/null || true
  fi
  if command -v rc-service >/dev/null 2>&1 && [[ -x /etc/init.d/virtualhere ]]; then
    rc-service virtualhere stop 2>/dev/null || true
  fi
  pkill -f "vhusbd" 2>/dev/null || true
  sleep 0.3
  echo "VirtualHere server stopped."
}

vh_restart() {
  vh_stop
  vh_start
  # Re-trigger udev add event on vhci-hcd if running in virtualhere usbip-vudc mode
  local cur_mode="" cur_udc=""
  [[ -f "$STATE_FILE" ]] && cur_mode="$(cat "$STATE_FILE")"
  [[ -f "$GADGET_DIR/UDC" ]] && cur_udc="$(cat "$GADGET_DIR/UDC")"
  if [[ "$cur_mode" == "virtualhere" && "$cur_udc" == usbip-vudc* ]]; then
    detach_vhci_loopback
    usbip_start >/dev/null
    sleep 0.3
    usbip attach -r 127.0.0.1 -d "$cur_udc" || true
  elif [[ "$cur_mode" == "virtualhere" && "$cur_udc" == dummy_udc* ]]; then
    echo "" > "$GADGET_DIR/UDC" 2>/dev/null || true
    sleep 0.3
    echo "$cur_udc" > "$GADGET_DIR/UDC"
    wait_for_hidg0
  fi
  echo "VirtualHere server restarted."
}

usbip_start() {
  if ! command -v usbipd >/dev/null 2>&1; then
    echo "Error: 'usbipd' not found." >&2
    return 1
  fi
  modprobe usbip-core 2>/dev/null || true
  modprobe usbip-vudc 2>/dev/null || true
  if ! usbipd_is_running; then
    usbipd -D --device
    sleep 0.3
  fi
  echo "usbipd (--device) listening on TCP :3240."
}

usbip_stop() {
  detach_vhci_loopback
  pkill -f "usbipd" 2>/dev/null || true
  sleep 0.2
  echo "usbipd stopped."
}

usbip_restart() {
  local cur_mode="" cur_udc=""
  [[ -f "$STATE_FILE" ]] && cur_mode="$(cat "$STATE_FILE")"
  [[ -f "$GADGET_DIR/UDC" ]] && cur_udc="$(cat "$GADGET_DIR/UDC")"
  usbip_stop
  usbip_start
  if [[ "$cur_mode" == "virtualhere" && "$cur_udc" == usbip-vudc* ]]; then
    modprobe vhci-hcd 2>/dev/null || true
    sleep 0.3
    usbip attach -r 127.0.0.1 -d "$cur_udc" || true
  fi
  echo "usbipd restarted."
}

teardown_gadget() {
  detach_vhci_loopback
  pkill -f "usbipd.*--device" 2>/dev/null || true

  if [[ ! -d "$GADGET_DIR" ]]; then
    return 0
  fi
  if [[ -f "$GADGET_DIR/UDC" ]]; then
    echo "" > "$GADGET_DIR/UDC" 2>/dev/null || true
  fi
  rm -f "$GADGET_DIR/configs/c.1/hid.usb0" 2>/dev/null || true
  rmdir "$GADGET_DIR/configs/c.1/strings/0x409" 2>/dev/null || true
  rmdir "$GADGET_DIR/configs/c.1" 2>/dev/null || true
  rmdir "$GADGET_DIR/functions/hid.usb0" 2>/dev/null || true
  rmdir "$GADGET_DIR/strings/0x409" 2>/dev/null || true
  rmdir "$GADGET_DIR" 2>/dev/null || true
}

create_gadget() {
  mkdir -p "$GADGET_DIR"
  echo "$USB_VID" > "$GADGET_DIR/idVendor"
  echo "$USB_PID" > "$GADGET_DIR/idProduct"
  echo "$USB_BCD_DEVICE" > "$GADGET_DIR/bcdDevice"
  echo "0x0200" > "$GADGET_DIR/bcdUSB"

  mkdir -p "$GADGET_DIR/strings/0x409"
  echo "$USB_SERIAL" > "$GADGET_DIR/strings/0x409/serialnumber"
  echo "$USB_MANUFACTURER" > "$GADGET_DIR/strings/0x409/manufacturer"
  echo "$USB_PRODUCT" > "$GADGET_DIR/strings/0x409/product"

  mkdir -p "$GADGET_DIR/configs/c.1/strings/0x409"
  echo "FIDO2 CTAPHID" > "$GADGET_DIR/configs/c.1/strings/0x409/configuration"
  echo 120 > "$GADGET_DIR/configs/c.1/MaxPower"

  mkdir -p "$GADGET_DIR/functions/hid.usb0"
  echo 0 > "$GADGET_DIR/functions/hid.usb0/protocol"
  echo 0 > "$GADGET_DIR/functions/hid.usb0/subclass"
  echo 64 > "$GADGET_DIR/functions/hid.usb0/report_length"
  write_report_desc "$GADGET_DIR/functions/hid.usb0/report_desc"

  ln -sf "$GADGET_DIR/functions/hid.usb0" "$GADGET_DIR/configs/c.1/hid.usb0"
}

wait_for_hidg0() {
  for _ in $(seq 1 25); do
    if [[ -c /dev/hidg0 ]]; then
      chmod 0666 /dev/hidg0 || true
      return 0
    fi
    sleep 0.1
  done
}

start_mode() {
  local mode="$1"
  if [[ "$mode" == "gadget" ]]; then
    if [[ -f /proc/device-tree/model ]] && tr -d '\0' < /proc/device-tree/model 2>/dev/null | grep -qiE "Pi [123] Model B"; then
      echo "Error: Hardware USB gadget mode is not supported on $(tr -d '\0' < /proc/device-tree/model) (use 'virtualhere' or 'usbip' mode)." >&2
      exit 1
    fi
    modprobe dwc2 2>/dev/null || true
    if [[ -z "$(find_hardware_udc || true)" ]]; then
      echo "Error: No hardware USB Device Controller (UDC) present on this machine/VM (use 'virtualhere' or 'usbip' mode)." >&2
      exit 1
    fi
  fi

  ensure_configfs
  teardown_gadget

  local udc=""
  local need_usbip_loopback="false"
  local need_usbip_export="false"

  case "$mode" in
    gadget)
      udc="$(find_hardware_udc)"
      ;;
    virtualhere)
      # Ensure VirtualHere is running BEFORE attaching so udev discovery sees the device immediately
      if [[ -x "$VH_BIN" ]] || command -v vhusbd >/dev/null 2>&1 || command -v vhusbdarm64 >/dev/null 2>&1 || command -v vhusbdx86_64 >/dev/null 2>&1; then
        vh_start >/dev/null 2>&1 || true
      fi
      if modprobe dummy_hcd 2>/dev/null && [[ -n "$(find_virtual_udc || true)" ]]; then
        udc="$(find_virtual_udc)"
      elif modprobe usbip-vudc 2>/dev/null; then
        modprobe vhci-hcd 2>/dev/null || true
        udc="$(find_usbip_vudc || true)"
        need_usbip_loopback="true"
      else
        echo "Error: Neither 'dummy_hcd' nor 'usbip-vudc' kernel module is available on $(uname -r)." >&2
        exit 1
      fi
      ;;
    usbip)
      if ! modprobe usbip-vudc 2>/dev/null; then
        echo "Error: 'usbip-vudc' kernel module is not available on $(uname -r)." >&2
        exit 1
      fi
      udc="$(find_usbip_vudc || true)"
      need_usbip_export="true"
      ;;
    *)
      echo "Unknown mode: $mode (expected 'virtualhere', 'usbip', or 'gadget')" >&2
      exit 2
      ;;
  esac

  if [[ -z "$udc" ]]; then
    echo "Error: No UDC found in /sys/class/udc for mode '${mode}'." >&2
    exit 1
  fi

  create_gadget
  echo "$udc" > "$GADGET_DIR/UDC"
  echo "$mode" > "$STATE_FILE"

  if [[ "$need_usbip_loopback" == "true" ]]; then
    if ! command -v usbipd >/dev/null 2>&1 || ! command -v usbip >/dev/null 2>&1; then
      echo "Error: 'usbip' tools are required for usbip-vudc loopback." >&2
      exit 1
    fi
    usbipd -D --device
    sleep 0.4
    usbip attach -r 127.0.0.1 -d "$udc"
  elif [[ "$need_usbip_export" == "true" ]]; then
    if ! command -v usbipd >/dev/null 2>&1; then
      echo "Error: 'usbipd' is required for direct USB/IP mode." >&2
      exit 1
    fi
    usbipd -D --device
  fi

  wait_for_hidg0
  echo "FIDOn't USB active: mode=${mode} udc=${udc} vid:pid=${USB_VID}:${USB_PID} dev=/dev/hidg0"
}

power_cycle() {
  if [[ ! -f "$GADGET_DIR/UDC" ]]; then
    echo "Error: Gadget is not currently active." >&2
    exit 1
  fi
  local udc mode="virtualhere"
  udc="$(cat "$GADGET_DIR/UDC")"
  [[ -f "$STATE_FILE" ]] && mode="$(cat "$STATE_FILE")"
  if [[ -z "$udc" ]]; then
    echo "Error: Gadget UDC is empty." >&2
    exit 1
  fi
  if [[ "$udc" == usbip-vudc* ]]; then
    detach_vhci_loopback
  fi
  echo "" > "$GADGET_DIR/UDC"
  sleep 1.2
  echo "$udc" > "$GADGET_DIR/UDC"
  if [[ "$udc" == usbip-vudc* ]]; then
    usbipd_is_running || usbipd -D --device
    if [[ "$mode" == "virtualhere" ]]; then
      sleep 0.3
      usbip attach -r 127.0.0.1 -d "$udc"
    fi
  fi
  wait_for_hidg0
  echo "Power-cycled USB gadget on UDC=${udc} (mode=${mode})"
}

print_status() {
  local mode="stopped" udc="none"
  [[ -f "$STATE_FILE" ]] && mode="$(cat "$STATE_FILE")"
  [[ -f "$GADGET_DIR/UDC" ]] && udc="$(cat "$GADGET_DIR/UDC")"
  echo "mode:        ${mode}"
  echo "udc:         ${udc:-none}"
  echo "hidg0:       $(ls -l /dev/hidg0 2>/dev/null || echo 'not present')"
  echo "virtualhere: $(vh_is_running && echo 'running (:7575)' || echo 'stopped')"
  echo "usbipd:      $(usbipd_is_running && echo 'running (:3240)' || echo 'stopped')"
  echo "avail_udc:   $(ls /sys/class/udc 2>/dev/null | tr '\n' ' ')"
}

CMD="${1:-status}"
case "$CMD" in
  gadget|virtualhere|usbip)
    require_root "$@"
    start_mode "$CMD"
    ;;
  power-cycle)
    require_root "$@"
    power_cycle
    ;;
  stop)
    require_root "$@"
    teardown_gadget
    echo "stopped" > "$STATE_FILE"
    echo "FIDOn't USB gadget stopped."
    ;;
  vh-start)
    require_root "$@"
    vh_start
    ;;
  vh-stop)
    require_root "$@"
    vh_stop
    ;;
  vh-restart)
    require_root "$@"
    vh_restart
    ;;
  usbip-start)
    require_root "$@"
    usbip_start
    ;;
  usbip-stop)
    require_root "$@"
    usbip_stop
    ;;
  usbip-restart)
    require_root "$@"
    usbip_restart
    ;;
  status)
    print_status
    ;;
  *)
    echo "Usage: $0 {virtualhere|usbip|gadget|power-cycle|stop|status|vh-start|vh-stop|vh-restart|usbip-start|usbip-stop|usbip-restart}" >&2
    exit 2
    ;;
esac
