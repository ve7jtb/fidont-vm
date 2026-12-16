# Shared by the native installer and Touchly2 builder from pi-runner/.
# Both callers retain fd 8 until rollout and any rollback have finished.
# /run is root-owned. A read-only descriptor suffices for flock on Linux.
lock_deployment() {
  local lock=/run/fidont-install.lock
  if [[ ! -e "$lock" ]]; then
    sudo touch "$lock" || return 1
  fi
  if [[ ! -r "$lock" ]]; then
    sudo chmod 0644 "$lock" || return 1
  fi
  exec 8<"$lock" || return 1
  flock -n 8 || { echo "Another installation is running" >&2; return 1; }
  [[ ! -e /run/fidont-dashboard-job ]] || { echo "Dashboard maintenance active" >&2; return 1; }
}

resolve_http_base() {
  local addr="127.0.0.1:8080"
  if [[ -f /etc/default/fidont-pi ]]; then
    local raw
    raw=$(python3 - <<'PY'
import pathlib, shlex
p = pathlib.Path("/etc/default/fidont-pi")
for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
    s = line.strip()
    if s.startswith("FIDONT_HTTP_ADDR="):
        val = s.split("=", 1)[1].strip()
        try:
            parts = shlex.split(val)
            val = parts[0] if parts else val
        except ValueError:
            val = val.strip('"').strip("'")
        print(val)
        break
PY
)
    [[ -n "$raw" ]] && addr="$raw"
  fi
  addr="${addr/#0.0.0.0:/127.0.0.1:}"
  addr="${addr/#\[::\]:/127.0.0.1:}"
  echo "http://${addr}"
}

verify_service_health() {
  local expected_ver="$1"
  local base_url="$2"
  local expected_fc="${3:-}"
  local expected_oc="${4:-}"
  local expected_tc="${5:-}"
  for _ in $(seq 1 15); do
    if systemctl is-active --quiet fidont-pi && python3 - "$expected_ver" "$base_url" "$expected_fc" "$expected_oc" "$expected_tc" <<'PY'
import json, sys, urllib.request
expected_ver, base_url, expected_fc, expected_oc, expected_tc = sys.argv[1:6]
with urllib.request.urlopen(f"{base_url}/api/status", timeout=2) as r:
    st = json.loads(r.read().decode("utf-8"))
if expected_ver:
    if not (st.get("version") == expected_ver): raise SystemExit(f"version mismatch: {st.get('version')} != {expected_ver}")
b = st.get("build", {})
if expected_fc:
    if not (b.get("fidont_commit") == expected_fc): raise SystemExit(f"fidont_commit mismatch: {b.get('fidont_commit')} != {expected_fc}")
if expected_oc:
    if not (b.get("opensk_commit") == expected_oc): raise SystemExit(f"opensk_commit mismatch: {b.get('opensk_commit')} != {expected_oc}")
if expected_tc:
    if not (b.get("rust_toolchain") == expected_tc): raise SystemExit(f"rust_toolchain mismatch: {b.get('rust_toolchain')} != {expected_tc}")
sys.path.insert(0, "scripts")
from release_provenance import PROFILE, verify_algorithms, source_digest, vendor_tree
from pathlib import Path
if expected_tc and b.get("vendor_sha256") != (vendor_tree(Path.cwd()) if Path("vendor").is_dir() else "unvendored"):
    raise SystemExit("Installed dependency fingerprint mismatch")
if expected_tc and b.get("source_sha256") != source_digest(Path.cwd().parent):
    raise SystemExit("Installed source fingerprint mismatch")
if expected_tc and any(b.get(k) != v or st.get(k) != v for k, v in PROFILE.items()):
    raise SystemExit("FN-DSA profile mismatch")
profile = st.get("usb_profile", "composite")
if profile not in ("composite", "hid", "ccid"):
    raise SystemExit("Invalid USB profile")
# Recovery and rollback also require a live controller, even for older
# installations whose installed gadget helper predates verify-mode.
import subprocess
mode = st.get("usb_mode")
if mode not in ("gadget", "usbip", "virtualhere"):
    raise SystemExit("USB transport inactive")
checker = Path("scripts/fidont-usb-gadget.sh").resolve()
subprocess.run(["sudo", "-n", str(checker), "verify-mode", mode, profile], timeout=5, check=True)
if profile in ("composite", "hid"):
    if not (st.get("hid_connected") is True): raise SystemExit("HID not connected")
if profile in ("composite", "ccid"):
    if not (st.get("ccid_connected") is True): raise SystemExit("CCID not connected")
with urllib.request.urlopen(f"{base_url}/api/metadata", timeout=2) as r:
    md = json.loads(r.read().decode("utf-8"))
gi = md.get("authenticatorGetInfo", {})
if not (len(gi.get("aaguid", "")) == 32): raise SystemExit("invalid GetInfo aaguid")
if not (gi.get("versions")): raise SystemExit("missing GetInfo versions")
if not (gi.get("algorithms")): raise SystemExit("missing GetInfo algorithms")

# Cross-check status snapshot consistency against GetInfo metadata
auth = st.get("authenticator", {})
status_aaguid = auth.get("aaguid", "").replace("-", "").lower()
if not (status_aaguid == gi["aaguid"].lower()): raise SystemExit(f"aaguid mismatch: status={status_aaguid} metadata={gi['aaguid']}")
if not (auth.get("firmware_version") == gi.get("firmwareVersion")): raise SystemExit("firmwareVersion mismatch")
if not (auth.get("min_pin_length") == gi.get("minPINLength")): raise SystemExit("minPINLength mismatch")
if not (auth.get("pin_set") == gi.get("options", {}).get("clientPin")): raise SystemExit("clientPin mismatch")
verify_algorithms(st, gi)
PY
    then
      local dir_mode store_mode
      if dir_mode=$(sudo stat -c '%a' /var/lib/fidont 2>/dev/null) \
        && store_mode=$(sudo stat -c '%a' /var/lib/fidont/store.bin 2>/dev/null) \
        && [[ "$dir_mode" == "700" && "$store_mode" == "600" ]]; then
        return 0
      fi
    fi
    sleep 1
  done
  return 1
}

require_active_usb() {
  case "$1" in
    gadget|usbip|virtualhere) return 0 ;;
    stopped|stop) echo "USB is stopped. Activate the desired transport before upgrading." >&2 ;;
    *) echo "Cannot confirm USB transport. Check gadget state before upgrading." >&2 ;;
  esac
  return 1
}

require_running_service() {
  systemctl is-active --quiet fidont-pi.service || {
    echo "Upgrade requires a running fidont-pi.service. Leaving it unchanged." >&2
    return 1
  }
}

deploy_candidate() {
  require_running_service || return 1
  local runner="$1" helper="$2"
  # 1. Validate candidate binaries before touching the live system
  test -x "$runner"
  "$runner" --help >/dev/null
  test -x "$helper"
  bash -n "$GADGET_SH"

  local active_mode
  active_mode=$(sudo cat /run/fidont-usb-mode) || return 1
  require_active_usb "$active_mode" || return 1
  sudo python3 -I scripts/deploy_state.py preflight /
  if sudo test -e /var/lib/fidont/scp_keys.bin; then
    sudo "$helper" --validate-scp /var/lib/fidont/scp_keys.bin
  fi
  HTTP_BASE="$(resolve_http_base)"
  BACKUP_DIR="/var/backups/fidont-deploy/$(date -u +%Y%m%dT%H%M%SZ)-$$"
  PREV_STATUS=$(curl -fsS --max-time 2 "${HTTP_BASE}/api/status" 2>/dev/null || true)
  PREV_VERSION=$(printf '%s' "$PREV_STATUS" | python3 -c 'import json,sys; d=json.loads(sys.stdin.read() or "{}"); print(d.get("version",""))' 2>/dev/null || true)
  PREV_FIDONT_COMMIT=$(printf '%s' "$PREV_STATUS" | python3 -c 'import json,sys; d=json.loads(sys.stdin.read() or "{}"); print(d.get("build",{}).get("fidont_commit",""))' 2>/dev/null || true)
  PREV_OPENSK_COMMIT=$(printf '%s' "$PREV_STATUS" | python3 -c 'import json,sys; d=json.loads(sys.stdin.read() or "{}"); print(d.get("build",{}).get("opensk_commit",""))' 2>/dev/null || true)

  echo "==> Creating versioned backup in ${BACKUP_DIR} (previous version: ${PREV_VERSION:-unknown})..."
  sudo install -d -m 0700 "$BACKUP_DIR"
  STATE_TOOL="$PWD/scripts/deploy_state.py"
  require_running_service || return 1
  trap 'sudo systemctl start fidont-pi; exit 1' INT TERM HUP
  sudo systemctl stop fidont-pi
  if ! sudo python3 -I "$STATE_TOOL" prepare "$BACKUP_DIR" "$PREV_FIDONT_COMMIT" "$EXPECTED_FIDONT_COMMIT" "$helper" "$runner" "$GADGET_SH"; then
    sudo systemctl start fidont-pi
    exit 1
  fi
  rollback_deploy() {
    trap - INT TERM HUP
    sudo systemctl stop fidont-pi || exit 1
    if ! sudo python3 -I "$STATE_TOOL" recover "$BACKUP_DIR"; then
      echo "Recovery stopped to preserve changed state. Service stopped, snapshot at $BACKUP_DIR" >&2
      exit 1
    fi
    if ! sudo systemctl restart fidont-pi; then
      echo "CRITICAL: Rollback restart of fidont-pi FAILED!" >&2
      exit 1
    fi
    if verify_service_health "$PREV_VERSION" "$HTTP_BASE" "$PREV_FIDONT_COMMIT" "$PREV_OPENSK_COMMIT"; then
      echo "ROLLBACK VERIFIED: restored previous fidont-pi (${PREV_VERSION:-unknown}) and verified original SHA-256 digests." >&2
    else
      echo "CRITICAL: Rollback binaries verified, but service health check FAILED!" >&2
    fi
    exit 1
  }

  # Run each deployment phase with explicit failure handling (independent of ERR trap inheritance)
  trap 'rollback_deploy interrupted' INT TERM HUP
  deploy_install_and_verify() {
    sudo python3 -I "$STATE_TOOL" migrate "$BACKUP_DIR" || return 1
    sudo chmod 0700 /var/lib/fidont || return 1
    for secret_file in /var/lib/fidont/store.bin /var/lib/fidont/scp_keys.bin /var/lib/fidont/packed_attestation.json; do
      if sudo test -f "$secret_file"; then
        sudo chmod 0600 "$secret_file" || return 1
      fi
    done
    sudo systemctl restart fidont-pi || return 1
    [[ "$(sudo cat /run/fidont-usb-mode)" == "$active_mode" ]] || return 1
    echo "==> Running post-deploy health & metadata consistency checks against ${HTTP_BASE}..."
    verify_service_health "$EXPECTED_VERSION" "$HTTP_BASE" "$EXPECTED_FIDONT_COMMIT" "$EXPECTED_OPENSK_COMMIT" "$EXPECTED_RUST_TOOLCHAIN" || return 1
    return 0
  }

  if ! deploy_install_and_verify; then
    rollback_deploy "install, restart, or health check failure"
  fi
  trap - INT TERM HUP
  echo "==> Deployment SUCCEEDED for v${EXPECTED_VERSION} (backup retained at ${BACKUP_DIR})"
}
