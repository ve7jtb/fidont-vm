#!/usr/bin/env bash
# One-command installer for FIDOn't standalone authenticator on Raspberry Pi 5.
#
# Usage:
#   sudo ./install-pi5.sh [--mode virtualhere|gadget] [--up-mode interactive|auto] \
#                         [--gpio-pin 17] [--led-pin none] [--with-virtualhere]

set -euo pipefail

USB_MODE="virtualhere"
UP_MODE="interactive"
GPIO_PIN="17"
LED_PIN="none"
HTTP_ADDR="0.0.0.0:8080"
INSTALL_VH="false"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode) USB_MODE="$2"; shift 2 ;;
    --up-mode) UP_MODE="$2"; shift 2 ;;
    --gpio-pin) GPIO_PIN="$2"; shift 2 ;;
    --led-pin) LED_PIN="$2"; shift 2 ;;
    --http-addr) HTTP_ADDR="$2"; shift 2 ;;
    --with-virtualhere) INSTALL_VH="true"; shift ;;
    -h|--help)
      echo "Usage: sudo $0 [--mode virtualhere|gadget] [--up-mode interactive|auto] [--gpio-pin 17|none] [--led-pin 27|none] [--http-addr 0.0.0.0:8080] [--with-virtualhere]"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "Please run with sudo: sudo $0 $*" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "${SCRIPT_DIR}/Cargo.toml" ]]; then
  RUNNER_DIR="${SCRIPT_DIR}"
elif [[ -f "${SCRIPT_DIR}/pi-runner/Cargo.toml" ]]; then
  RUNNER_DIR="${SCRIPT_DIR}/pi-runner"
else
  echo "Error: Could not locate pi-runner/Cargo.toml relative to ${SCRIPT_DIR}" >&2
  exit 1
fi
BUILD_USER="${SUDO_USER:-$USER}"
BUILD_HOME="$(eval echo "~${BUILD_USER}")"

MODEL_STR="$(tr -d '\0' < /proc/device-tree/model 2>/dev/null || echo 'Raspberry Pi')"
HOST_SHORT="$(hostname -s 2>/dev/null || echo 'pi')"

# Pi 1B/2B/3B/3B+ wire the SoC's sole dwc2 controller into an onboard USB hub + Ethernet
# chip (LAN951x / LAN7515) and have no data lines on the micro-USB power port.
# Enabling dwc2 peripheral mode there would break onboard Ethernet and USB-A ports!
GADGET_CAPABLE="true"
if echo "$MODEL_STR" | grep -qiE "Pi [123] Model B"; then
  GADGET_CAPABLE="false"
  if [[ "$USB_MODE" == "gadget" ]]; then
    echo "WARNING: ${MODEL_STR} has no hardware USB gadget port (micro-USB is power-only and SoC USB goes to the onboard hub/Ethernet)." >&2
    echo "         Switching --mode from 'gadget' to 'virtualhere'." >&2
    USB_MODE="virtualhere"
  fi
fi

echo "==> Installing FIDOn't standalone authenticator on ${HOST_SHORT} (${MODEL_STR})"
echo "    USB mode:   ${USB_MODE} (hardware gadget capable: ${GADGET_CAPABLE})"
echo "    UP mode:    ${UP_MODE}"
echo "    GPIO pin:   ${GPIO_PIN} (active-low to GND with pull-up)"
echo "    LED pin:    ${LED_PIN}"
echo "    Web UI:     http://<pi-ip>:${HTTP_ADDR##*:}/"

# 1. Install prebuilt aarch64 fidont-pi binary if available; otherwise install rustup and build natively
PREBUILT="${SCRIPT_DIR}/bin/fidont-pi"
if [[ -x "$PREBUILT" ]] && uname -m | grep -qiE "^(aarch64|arm64)$" && head -c 20 "$PREBUILT" | grep -q $'\x7fELF\x02\x01\x01'; then
  echo "==> Using prebuilt aarch64 fidont-pi binary"
  install -m 0755 "$PREBUILT" /usr/local/bin/fidont-pi
else
  CARGO_BIN="${BUILD_HOME}/.cargo/bin/cargo"
  if [[ ! -x "$CARGO_BIN" ]]; then
    echo "==> Installing rustup + nightly toolchain for ${BUILD_USER}..."
    apt-get update -qq
    apt-get install -y -qq curl build-essential pkg-config
    su - "$BUILD_USER" -c 'curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain nightly'
  fi
  echo "==> Building fidont-pi natively (release mode, opt-level=3)..."
  su - "$BUILD_USER" -c "export PATH=\"${BUILD_HOME}/.cargo/bin:\$PATH\"; cd \"${RUNNER_DIR}\" && cargo +nightly build --release --bin fidont-pi"
  install -m 0755 "${RUNNER_DIR}/target/release/fidont-pi" /usr/local/bin/fidont-pi
fi

# 2. Install prebuilt static fidont-provision-store CLI if available
PROVISION_PREBUILT="${SCRIPT_DIR}/bin/fidont-provision-store-linux-arm64"
if [[ -x "$PROVISION_PREBUILT" ]] && uname -m | grep -qiE "^(aarch64|arm64)$"; then
  install -m 0755 "$PROVISION_PREBUILT" /usr/local/bin/fidont-provision-store
fi

# 3. Install gadget script, config, and persistent state directory
install -m 0755 "${RUNNER_DIR}/scripts/fidont-usb-gadget.sh" /usr/local/bin/fidont-usb-gadget.sh
mkdir -p /var/lib/fidont
chmod 0755 /var/lib/fidont

cat > /etc/default/fidont-pi <<EOF
# FIDOn't Raspberry Pi Configuration
# Switch modes anytime by editing FIDONT_USB_MODE (gadget | virtualhere) and running:
#   sudo systemctl restart fidont-usb-gadget fidont-pi
FIDONT_USB_MODE=${USB_MODE}
FIDONT_USB_PROFILE=composite
FIDONT_CCID_FFS_DIR=/dev/ffs-ccid
FIDONT_CCID_SECURITY=optional
FIDONT_UP_MODE=${UP_MODE}
FIDONT_HTTP_ADDR=${HTTP_ADDR}
FIDONT_GPIO_PIN=${GPIO_PIN}
FIDONT_LED_PIN=${LED_PIN}
FIDONT_USB_VID=0x18d1
FIDONT_USB_PID=0x0239
FIDONT_USB_SERIAL="FIDONT-${HOST_SHORT^^}-0001"
FIDONT_USB_PRODUCT="Wasefire FIDOnt (${HOST_SHORT})"
FIDONT_EXTRA_ARGS=""
EOF

# 4. Configure USB peripheral mode overlay under [all] in /boot/firmware/config.txt (only on gadget-capable Pis)
BOOT_CFG="/boot/firmware/config.txt"
if [[ "$GADGET_CAPABLE" == "true" && -f "$BOOT_CFG" ]]; then
  if ! grep -q '# Enable Pi 5 USB-C gadget/peripheral mode for FIDOnt' "$BOOT_CFG"; then
    echo "==> Appending '[all] dtoverlay=dwc2,dr_mode=peripheral' to ${BOOT_CFG}"
    printf '\n[all]\n# Enable Pi 5 USB-C gadget/peripheral mode for FIDOnt\ndtoverlay=dwc2,dr_mode=peripheral\n' >> "$BOOT_CFG"
    NEEDS_REBOOT="true"
  fi
fi

# Ensure usbip userland tools are present if virtualhere mode is used on kernels without dummy_hcd
if [[ "$USB_MODE" == "virtualhere" ]] && ! command -v usbip >/dev/null 2>&1; then
  apt-get update -qq && apt-get install -y -qq usbip || true
fi

# 5. Install systemd units
install -m 0644 "${RUNNER_DIR}/systemd/fidont-usb-gadget.service" /etc/systemd/system/fidont-usb-gadget.service
install -m 0644 "${RUNNER_DIR}/systemd/fidont-pi.service" /etc/systemd/system/fidont-pi.service

# 6. Optional VirtualHere USB Server installation & config (only exports FIDOn't 18d1:0239)
if [[ "$INSTALL_VH" == "true" ]]; then
  echo "==> Installing VirtualHere USB Server (vhusbdarm64)..."
  mkdir -p /usr/local/sbin /usr/local/etc/virtualhere
  if [[ ! -x /usr/local/sbin/vhusbdarm64 ]]; then
    curl -fsSL https://www.virtualhere.com/sites/default/files/usbserver/vhusbdarm64 -o /usr/local/sbin/vhusbdarm64
    chmod 0755 /usr/local/sbin/vhusbdarm64
  fi
  cat > /usr/local/etc/virtualhere/fidont-config.ini <<EOF
ServerName=FIDOnt Pi 5
AllowedDevices=18d1/0239
EOF
  install -m 0644 "${RUNNER_DIR}/systemd/virtualhere-fidont.service" /etc/systemd/system/virtualhere-fidont.service
  systemctl daemon-reload
  systemctl enable --now virtualhere-fidont.service || true
fi

systemctl daemon-reload
systemctl enable fidont-usb-gadget.service fidont-pi.service
systemctl restart fidont-usb-gadget.service || true
systemctl restart fidont-pi.service || true

echo ""
echo "==> Done! Status:"
/usr/local/bin/fidont-usb-gadget.sh status || true
systemctl --no-pager -l status fidont-pi.service | head -n 15 || true
if [[ "${NEEDS_REBOOT:-false}" == "true" && "$USB_MODE" == "gadget" ]]; then
  echo ""
  echo "NOTE: /boot/firmware/config.txt was updated for dwc2 USB-C gadget mode. Please reboot once."
fi
