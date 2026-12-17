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
PROVISION_PREBUILT="$SCRIPT_DIR/bin/fidont-provision-store-linux-arm64"
[[ "$(uname -m)" =~ ^(aarch64|arm64)$ ]] || { echo "ARM64 required" >&2; exit 1; }
if [[ -e "$PREBUILT" || -e "$PROVISION_PREBUILT" ]]; then
  test -x "$PREBUILT"
  test -x "$PROVISION_PREBUILT"
  runner="$PREBUILT"
  helper="$PROVISION_PREBUILT"
else
  CARGO_BIN="${BUILD_HOME}/.cargo/bin/cargo"
  TOOLCHAIN_CHANNEL="$(sed -n 's/^channel *= *"\([^"]*\)"/\1/p' "${RUNNER_DIR}/rust-toolchain.toml" 2>/dev/null | head -n1)"
  TOOLCHAIN_CHANNEL="${TOOLCHAIN_CHANNEL:-1.99.1}"
  if [[ ! -x "$CARGO_BIN" ]]; then
    echo "==> Installing rustup + pinned Rust toolchain (${TOOLCHAIN_CHANNEL}) for ${BUILD_USER}..."
    apt-get update -qq
    apt-get install -y -qq curl build-essential pkg-config
    su - "$BUILD_USER" -c "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain ${TOOLCHAIN_CHANNEL}"
  fi
  CARGO_OFFLINE_FLAG=""
  if [[ -d "${RUNNER_DIR}/vendor" && -f "${RUNNER_DIR}/.cargo/config.toml" ]]; then
    CARGO_OFFLINE_FLAG="--offline"
  fi
  echo "==> Building fidont-pi natively (release mode, --locked ${CARGO_OFFLINE_FLAG})..."
  su - "$BUILD_USER" -c "export PATH=\"${BUILD_HOME}/.cargo/bin:\$PATH\"; cd \"${RUNNER_DIR}\" && cargo build --release --locked ${CARGO_OFFLINE_FLAG} --bin fidont-pi --bin fidont-provision-store"
  runner="$RUNNER_DIR/target/release/fidont-pi"
  helper="$RUNNER_DIR/target/release/fidont-provision-store"
fi

cd "$RUNNER_DIR"
export PYTHONDONTWRITEBYTECODE=1
# Resolve the invoking user's checkout when this installer runs via sudo.
if [[ -e ../.git ]]; then
  export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0="$(cd .. && pwd -P)"
fi
source scripts/deploy.sh
GADGET_SH="$PWD/scripts/fidont-usb-gadget.sh"
# Check both executables before replacing any installed files.
identity=$(python3 - "$runner" "$helper" <<'PYTHON'
import json, subprocess, sys, tomllib
from pathlib import Path
sys.path.insert(0, "scripts")
from release_provenance import (verify_binary, verify_helper, source_digest, vendor_tree,
                                file_record, check_record, check_sources)
runner, helper = map(Path, sys.argv[1:])
root = Path.cwd().parent
cargo = tomllib.loads(Path("Cargo.toml").read_text())
manifest = root / "BUILD_PROVENANCE.json"
prov = json.loads(manifest.read_text()) if manifest.exists() else None
commit = (prov["fidont_vm_commit"] if prov else
          subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip())
expected = dict(fidont_vm_commit=commit, fidont_vm_version=cargo["package"]["version"],
                opensk_commit=cargo["dependencies"]["opensk"]["rev"],
                rust_toolchain=tomllib.loads(Path("rust-toolchain.toml").read_text())["toolchain"]["channel"],
                source_sha256=source_digest(root), cargo_lock_sha256=file_record(Path("Cargo.lock"))["sha256"],
                vendor_sha256=vendor_tree(Path.cwd()) if Path("vendor").is_dir() else "unvendored")
check_sources(prov if prov else expected, expected)
if runner.parent.name == "bin":
    if not prov or prov.get("prebuilt_binaries_verified") is not True:
        raise SystemExit("Verified release bundle required")
    for path in (runner, helper):
        key = path.relative_to(root).as_posix()
        check_record(key, prov["artifacts"][key], file_record(path))
verify_binary(runner, expected, "arm64")
verify_helper(helper.read_bytes(), expected, "arm64")
print(expected["fidont_vm_version"], commit, expected["opensk_commit"], expected["rust_toolchain"])
PYTHON
)
read -r EXPECTED_VERSION EXPECTED_FIDONT_COMMIT EXPECTED_OPENSK_COMMIT EXPECTED_RUST_TOOLCHAIN <<< "$identity"
lock_deployment
# Optional VirtualHere USB Server installation & config (only exports FIDOn't 18d1:0239)
install_virtualhere() (
  [[ "$INSTALL_VH" == "true" ]] || exit 0
  echo "==> Installing VirtualHere USB Server (vhusbdarm64)..."
  mkdir -p /usr/local/sbin /usr/local/etc/virtualhere
  if [[ ! -x /usr/local/sbin/vhusbdarm64 ]]; then
    download=$(mktemp)
    trap 'rm -f "$download"' EXIT
    curl -fsSL https://www.virtualhere.com/sites/default/files/usbserver/vhusbdarm64 -o "$download"
    install -m 0755 "$download" /usr/local/sbin/vhusbdarm64
  fi
  if [[ ! -e /usr/local/etc/virtualhere/fidont-config.ini ]]; then
    cat > /usr/local/etc/virtualhere/fidont-config.ini <<EOF
ServerName=FIDOnt Pi 5
AllowedDevices=18d1/0239
EOF
  fi
  [[ -e /etc/systemd/system/virtualhere-fidont.service ]] || install -m 0644 "${RUNNER_DIR}/systemd/virtualhere-fidont.service" /etc/systemd/system/virtualhere-fidont.service
  systemctl daemon-reload
  systemctl enable --now virtualhere-fidont.service
)

pending=/var/lib/fidont/.install-pending
init=/var/lib/fidont/store.initialize
phase() {
  printf '%s\n' "$1" > "$pending/next"
  mv "$pending/next" "$pending/phase"
}
finish_install() {
  [[ ! -e "$init" && -s /var/lib/fidont/store.bin && -s /var/lib/fidont/scp_keys.bin ]] || return 1
  rm -f "$pending/phase" "$pending/next" "$pending/identity"
  rmdir "$pending"
}
if [[ ! -d "$pending" ]] && systemctl cat fidont-pi.service >/dev/null 2>&1; then
  echo "Upgrading existing installation with current settings and service units"
  deploy_candidate "$runner" "$helper"
  install_virtualhere
  exit 0
fi

if [[ -d "$pending" ]]; then
  [[ ! -L "$pending" && "$(stat -c %u "$pending")" == 0 ]] || exit 1
  if [[ -e "$pending/phase" && "$(cat "$pending/phase")" == "reboot-$(cat /proc/sys/kernel/random/boot_id)" ]]; then
    NEEDS_REBOOT=true
  elif systemctl is-active --quiet fidont-pi.service; then
    # Finish the running installation against its own identity, even when
    # invoked from a newer bundle. Older journals have only the installed CLI.
    installed=/usr/local/bin/fidont-pi
    base=$(resolve_http_base)
    previous=$("$installed" --build-info | python3 -c '
import json, sys, urllib.request
from pathlib import Path
record = Path(sys.argv[1])
installed = json.load(sys.stdin)
if record.exists() and json.loads(record.read_text()) != installed:
    raise SystemExit("Interrupted install identity mismatch")
with urllib.request.urlopen(sys.argv[2] + "/api/status", timeout=3) as response:
    running = json.load(response)
b = installed["build"]
if running["build"] != b or running["version"] != installed["version"]:
    raise SystemExit("Running service differs from installed binary")
print(installed["version"], b["fidont_commit"], b["opensk_commit"])
' "$pending/identity" "$base")
    read -r old_version old_commit old_opensk <<< "$previous"
    verify_service_health "$old_version" "$base" "$old_commit" "$old_opensk"
    finish_install
    if ! cmp -s "$installed" "$runner" || ! cmp -s /usr/local/bin/fidont-provision-store "$helper"; then
      deploy_candidate "$runner" "$helper"
      install_virtualhere
    fi
    exit 0
  fi
  echo "Resuming interrupted installation"
  if [[ ! -f "$init" && ( -e /var/lib/fidont/store.bin || -e /var/lib/fidont/scp_keys.bin || -e "$pending/phase" ) ]]; then
    python3 -I scripts/deploy_state.py preflight /
  fi
elif [[ -e /var/lib/fidont/store.bin || -e /var/lib/fidont/scp_keys.bin || -e /usr/local/bin/fidont-pi || -e /etc/systemd/system/fidont-pi.service ]]; then
  echo "Existing installation without service unit. Restore the unit before upgrading." >&2
  exit 1
fi
if [[ "$USB_MODE" == virtualhere && "$INSTALL_VH" != true && ! -x /usr/local/sbin/vhusbdarm64 ]] &&
   ! command -v vhusbd >/dev/null && ! command -v vhusbdarm64 >/dev/null; then
  echo "VirtualHere requires --with-virtualhere or an installed server. Alternatively use --mode gadget." >&2
  exit 1
fi
install -d -m 0700 /var/lib/fidont
[[ -d "$pending" ]] || mkdir -m 0700 "$pending"
if [[ ! -e "$pending/phase" && ! -e /var/lib/fidont/store.bin && ! -e /var/lib/fidont/scp_keys.bin ]]; then
  echo fresh > "$init"
fi
if [[ "${NEEDS_REBOOT:-false}" != true ]]; then phase installing; fi
rm -f "$pending/identity"
install_virtualhere
install -m 0755 "$runner" /usr/local/bin/fidont-pi
install -m 0755 "$helper" /usr/local/bin/fidont-provision-store

# 3. Install gadget script, config, and persistent state directory
install -m 0755 "${RUNNER_DIR}/scripts/fidont-usb-gadget.sh" /usr/local/bin/fidont-usb-gadget.sh
for secret_file in /var/lib/fidont/store.bin /var/lib/fidont/scp_keys.bin /var/lib/fidont/packed_attestation.json; do
  if [[ -f "$secret_file" ]]; then
    chmod 0600 "$secret_file"
  fi
done

DEFAULT_CFG_TMP="$(mktemp)"
cat > "$DEFAULT_CFG_TMP" <<EOF
# FIDOn't Raspberry Pi Configuration
# Switch modes anytime by editing FIDONT_USB_MODE (gadget | virtualhere) and running:
#   sudo systemctl restart fidont-usb-gadget fidont-pi
FIDONT_USB_MODE=${USB_MODE}
FIDONT_USB_PROFILE=composite
FIDONT_CREDENTIAL_MANAGEMENT=off
FIDONT_FACTORY_PROFILE=enterprise
FIDONT_FACTORY_ALWAYS_UV=false
FIDONT_FACTORY_MIN_PIN_LENGTH=4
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

if [[ -f /etc/default/fidont-pi ]]; then
  echo "==> Preserving existing /etc/default/fidont-pi (saving reference template to /etc/default/fidont-pi.new)"
  install -m 0644 "$DEFAULT_CFG_TMP" /etc/default/fidont-pi.new
  python3 - /etc/default/fidont-pi "$DEFAULT_CFG_TMP" <<'PY'
import pathlib, re, sys
dst = pathlib.Path(sys.argv[1])
src = pathlib.Path(sys.argv[2])
existing_text = dst.read_text(encoding="utf-8", errors="replace")
existing_keys = set()
for line in existing_text.splitlines():
    m = re.match(r"^\s*(?:export\s+)?(FIDONT_[A-Z0-9_]+)\s*=", line)
    if m:
        existing_keys.add(m.group(1))
additions = []
for line in src.read_text(encoding="utf-8").splitlines():
    m = re.match(r"^(FIDONT_[A-Z0-9_]+)=", line)
    if m and m.group(1) not in existing_keys:
        additions.append(line)
if additions:
    if existing_text and not existing_text.endswith("\n"):
        existing_text += "\n"
    dst.write_text(existing_text + "\n".join(additions) + "\n", encoding="utf-8")
PY
else
  install -m 0644 "$DEFAULT_CFG_TMP" /etc/default/fidont-pi
fi
rm -f "$DEFAULT_CFG_TMP"

# 4. Configure USB peripheral mode overlay under [all] in /boot/firmware/config.txt (only on gadget-capable Pis)
BOOT_CFG="/boot/firmware/config.txt"
if [[ "$GADGET_CAPABLE" == "true" && -f "$BOOT_CFG" ]]; then
  # A matching directive inside a model-specific section is not global.
  if ! awk '
    { sub(/#.*/, ""); gsub(/[[:space:]]/, "") }
    /^\[/ { global_section = ($0 == "[all]") }
    global_section && $0 == "dtoverlay=dwc2,dr_mode=peripheral" { found = 1 }
    END { exit !found }
  ' "$BOOT_CFG"; then
    echo "==> Appending '[all] dtoverlay=dwc2,dr_mode=peripheral' to ${BOOT_CFG}"
    NEEDS_REBOOT="true"
    phase "reboot-$(cat /proc/sys/kernel/random/boot_id)"
    sync -f "$pending"
    printf '\n[all]\n# Enable Pi 5 USB-C gadget/peripheral mode for FIDOnt\ndtoverlay=dwc2,dr_mode=peripheral\n' >> "$BOOT_CFG"
    sync -f "$BOOT_CFG"
  fi
fi

# Ensure usbip userland tools are present if virtualhere mode is used on kernels without dummy_hcd
if [[ "$USB_MODE" == "virtualhere" ]] && ! command -v usbip >/dev/null 2>&1; then
  apt-get update -qq && apt-get install -y -qq usbip || true
fi

# 5. Install systemd units
install -m 0644 "${RUNNER_DIR}/systemd/fidont-usb-gadget.service" /etc/systemd/system/fidont-usb-gadget.service
install -m 0644 "${RUNNER_DIR}/systemd/fidont-pi.service" /etc/systemd/system/fidont-pi.service


systemctl daemon-reload
systemctl enable fidont-usb-gadget.service fidont-pi.service
if [[ "${NEEDS_REBOOT:-false}" == "true" ]]; then
  echo "==> Reboot required to activate dtoverlay=dwc2; skipping immediate service restart."
else
  "$runner" --build-info > "$pending/next"
  mv "$pending/next" "$pending/identity"
  phase starting
  sync -f "$pending"
  systemctl restart fidont-usb-gadget.service
  systemctl restart fidont-pi.service
  verify_service_health "$EXPECTED_VERSION" "$(resolve_http_base)" "$EXPECTED_FIDONT_COMMIT" "$EXPECTED_OPENSK_COMMIT" "$EXPECTED_RUST_TOOLCHAIN"
  finish_install
fi

echo ""
echo "==> Done! Status:"
/usr/local/bin/fidont-usb-gadget.sh status || true
systemctl --no-pager -l status fidont-pi.service | head -n 15 || true
if [[ "${NEEDS_REBOOT:-false}" == "true" && "$USB_MODE" == "gadget" ]]; then
  echo ""
  echo "NOTE: /boot/firmware/config.txt was updated for dwc2 USB-C gadget mode. Please reboot once."
fi
