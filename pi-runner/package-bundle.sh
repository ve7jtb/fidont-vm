#!/usr/bin/env bash
# Package self-contained FIDOn't Raspberry Pi 5 / Pi 3B+ bundle (fidont-pi-bundle.tar.gz)
# and lightweight cross-platform attestation & management tools archive (fidont-tools.tar.gz).

set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OPENSK_ROOT="${OPENSK_ROOT:-/Users/jbradley/AntiGravity project/OpenSK}"
PREBUILT_DIR="${PREBUILT_DIR:-}"
POSITIONAL=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --prebuilt-dir) PREBUILT_DIR="$2"; shift 2 ;;
    *) POSITIONAL+=("$1"); shift ;;
  esac
done
OUT_FILE="${POSITIONAL[0]:-/Users/jbradley/AntiGravity project/fidont-pi-bundle.tar.gz}"
TOOLS_OUT_FILE="${POSITIONAL[1]:-$(dirname "$OUT_FILE")/fidont-tools.tar.gz}"

PYTHON_BIN="${OPENSK_ROOT}/.venv/bin/python"
if [[ ! -x "${PYTHON_BIN}" ]]; then
  PYTHON_BIN="python3"
fi

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

populate_tools_and_certs() {
  local dest="$1"
  mkdir -p "${dest}/tools" "${dest}/bin"

  OPENSK_ROOT="$OPENSK_ROOT" "$PYTHON_BIN" - "$REPO_ROOT" "$dest" <<'PYTHON'
import sys, tomllib
from pathlib import Path
root, dest = map(Path, sys.argv[1:])
sys.path.insert(0, str(root / "pi-runner/scripts"))
from release_provenance import management_files
rev = tomllib.loads((root / "pi-runner/Cargo.toml").read_text())["dependencies"]["opensk"]["rev"]
for name, data in management_files(root, rev, False).items():
    target = dest / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
PYTHON
  chmod +x "$dest/tools/gen_key_materials.sh" "$dest/bin/fidont-vm"
  if [[ -f "$dest/crypto_data_enterprise/gen_enterprise_key.py" ]]; then
    chmod +x "$dest/crypto_data_enterprise/gen_enterprise_key.py"
  fi
}

# 1. Full Raspberry Pi & offline build bundle (fidont-pi-bundle.tar.gz)
if [[ "${SKIP_AUDIT:-0}" != "1" ]]; then
  if command -v cargo-audit >/dev/null 2>&1; then
    echo "==> Auditing locked dependencies (cargo audit)..."
    cargo audit --file "${SCRIPT_DIR}/Cargo.lock"
  else
    echo "ERROR: cargo-audit is required for release packaging (install via 'cargo install cargo-audit', or set SKIP_AUDIT=1 for local dev)." >&2
    exit 1
  fi
fi

BUNDLE_DIR="${STAGE_DIR}/fidont-pi-bundle"
mkdir -p "${BUNDLE_DIR}/pi-runner"

"${PYTHON_BIN}" - "$REPO_ROOT" "$BUNDLE_DIR" <<'PYTHON'
import shutil, sys
from pathlib import Path
root, bundle = map(Path, sys.argv[1:])
sys.path.insert(0, str(root / "pi-runner/scripts"))
from release_provenance import source_files, file_record
extras = ("README.md", "utm/README.md")
for name in [*source_files(root), *("pi-runner/" + n for n in extras)]:
    file_record(root / name)
    (bundle / name).parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(root / name, bundle / name)
PYTHON

# Preserve Cargo.toml and Cargo.lock intact and vendor all crates.io + pinned git dependencies
# so offline builds succeed deterministically via `cargo build --locked --offline`.
echo "==> Vendoring locked dependencies for offline builds..."
mkdir -p "${BUNDLE_DIR}/pi-runner/.cargo"
(
  cd "${BUNDLE_DIR}/pi-runner"
  cargo vendor --locked --offline vendor > .cargo/config.toml 2>/dev/null \
    || cargo vendor --locked vendor > .cargo/config.toml
)

populate_tools_and_certs "${BUNDLE_DIR}"

# Never implicitly reuse stale binaries from pi-runner/bin/.
# Only include prebuilt Linux binaries when an explicit, provenance-verified --prebuilt-dir is supplied.
PREBUILT_VERIFIED="false"
if [[ -n "$PREBUILT_DIR" ]]; then
  echo "==> Verifying prebuilt binaries from ${PREBUILT_DIR}..."
  "${PYTHON_BIN}" - "${REPO_ROOT}" "${SCRIPT_DIR}" "${PREBUILT_DIR}" "${BUNDLE_DIR}/pi-runner" <<'PY'
import hashlib, json, pathlib, subprocess, sys, tomllib
repo_root = pathlib.Path(sys.argv[1])
pi_runner = pathlib.Path(sys.argv[2])
prebuilt = pathlib.Path(sys.argv[3])
prov_path = prebuilt / "BUILD_PROVENANCE.json"
if not prov_path.is_file():
    raise SystemExit(f"ERROR: Missing {prov_path} in --prebuilt-dir")
prov = json.loads(prov_path.read_text(encoding="utf-8"))
ct = tomllib.loads((pi_runner / "Cargo.toml").read_text(encoding="utf-8"))
tc_path = pi_runner / "rust-toolchain.toml"
tc = tomllib.loads(tc_path.read_text(encoding="utf-8")) if tc_path.is_file() else {}
expected = {
    "fidont_vm_version": ct.get("package", {}).get("version", ""),
    "fidont_vm_commit": subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo_root, capture_output=True, text=True).stdout.strip(),
    "opensk_commit": ct.get("dependencies", {}).get("opensk", {}).get("rev", ""),
    "rust_toolchain": tc.get("toolchain", {}).get("channel", ""),
    "cargo_lock_sha256": hashlib.sha256((pi_runner / "Cargo.lock").read_bytes()).hexdigest(),
}
sys.path.insert(0, str(pi_runner / "scripts"))
from release_provenance import check_sources, check_record, file_record, verify_binary
from release_provenance import source_digest, builder_digest, builder_inventory_digest, dirty_tree
expected.update(builder_sha256=builder_digest(repo_root), source_sha256=source_digest(repo_root), source_dirty=dirty_tree(repo_root))
from release_provenance import vendor_tree, verify_helper, TARGETS
expected["vendor_sha256"] = vendor_tree(pathlib.Path(sys.argv[4]))
check_sources(prov, expected)
for arch in TARGETS:
    ident = verify_helper((prebuilt / f"fidont-provision-store-linux-{arch}").read_bytes(), expected, arch)
    if prov.get("helpers", {}).get(arch) != ident:
        raise SystemExit("Provisioning receipt mismatch")
for fname in ("fidont-pi-arm64", "fidont-provision-store-linux-arm64", "fidont-provision-store-linux-amd64"):
    check_record(fname, prov.get("artifacts", {}).get(fname), file_record(prebuilt / fname))
identity = verify_binary(prebuilt / "fidont-pi-arm64", expected, "arm64")
if prov.get("applications", {}).get("arm64") != identity:
    raise SystemExit("Missing or inconsistent builder ARM64 application identity")
PY
  install -m 0755 "${PREBUILT_DIR}/fidont-pi-arm64" "${BUNDLE_DIR}/bin/fidont-pi"
  install -m 0755 "${PREBUILT_DIR}/fidont-provision-store-linux-arm64" "${BUNDLE_DIR}/bin/fidont-provision-store-linux-arm64"
  install -m 0755 "${PREBUILT_DIR}/fidont-provision-store-linux-amd64" "${BUNDLE_DIR}/bin/fidont-provision-store-linux-amd64"
  PREBUILT_VERIFIED="true"
fi
cp "${SCRIPT_DIR}/install-pi5.sh" "${BUNDLE_DIR}/install-pi5.sh"
chmod +x "${BUNDLE_DIR}/install-pi5.sh" "${BUNDLE_DIR}/pi-runner/install-pi5.sh" "${BUNDLE_DIR}/pi-runner/scripts/fidont-usb-gadget.sh"
cp "${REPO_ROOT}/README.md" "${BUNDLE_DIR}/README.md"

# Embed machine-readable build provenance so release packaging can verify exact source/lockfile/binary match
"${PYTHON_BIN}" - "${REPO_ROOT}" "${SCRIPT_DIR}" "${BUNDLE_DIR}/BUILD_PROVENANCE.json" "aarch64" "${PREBUILT_VERIFIED}" "${BUNDLE_DIR}/bin/fidont-pi" <<'PY'
import datetime, hashlib, json, pathlib, subprocess, sys, tomllib
repo_root = pathlib.Path(sys.argv[1])
pi_runner = pathlib.Path(sys.argv[2])
out_path = pathlib.Path(sys.argv[3])
target_arch = sys.argv[4]
prebuilt_verified = sys.argv[5] == "true"
prebuilt_bin = pathlib.Path(sys.argv[6])
cargo_toml = tomllib.loads((pi_runner / "Cargo.toml").read_text(encoding="utf-8"))
tc_path = pi_runner / "rust-toolchain.toml"
tc_toml = tomllib.loads(tc_path.read_text(encoding="utf-8")) if tc_path.is_file() else {}
lock_sha = hashlib.sha256((pi_runner / "Cargo.lock").read_bytes()).hexdigest()
commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo_root, capture_output=True, text=True).stdout.strip()
prov = {
    "schema_version": 2,
    "bundle_kind": "release" if prebuilt_verified else "source",
    "prebuilt_binaries_verified": prebuilt_verified,
    "fidont_pi_arm64_sha256": hashlib.sha256(prebuilt_bin.read_bytes()).hexdigest() if prebuilt_bin.is_file() else "",
    "fidont_vm_version": cargo_toml.get("package", {}).get("version", ""),
    "fidont_vm_commit": commit,
    "opensk_commit": cargo_toml.get("dependencies", {}).get("opensk", {}).get("rev", ""),
    "rust_toolchain": tc_toml.get("toolchain", {}).get("channel", ""),
    "cargo_lock_sha256": lock_sha,
    "target_arch": target_arch,
    "built_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
sys.path.insert(0, str(pi_runner / "scripts"))
from release_provenance import bundle_inventory, verify_binary
from release_provenance import source_digest, builder_digest, builder_inventory_digest, dirty_tree, inventory_digest
prov.update(builder_sha256=builder_digest(repo_root), source_sha256=source_digest(repo_root), source_dirty=dirty_tree(repo_root))
from release_provenance import vendor_digest
prov["artifacts"] = bundle_inventory(out_path.parent)
prov["vendor_sha256"] = vendor_digest(prov["artifacts"])
if builder_inventory_digest(prov["artifacts"]) != prov["builder_sha256"]:
    raise SystemExit("Packaged builders differ from checkout")
if inventory_digest(prov["artifacts"]) != prov["source_sha256"]:
    raise SystemExit("Packaged sources differ from checkout")
if prebuilt_verified:
    prov["application"] = verify_binary(prebuilt_bin, prov, "arm64")
out_path.write_text(json.dumps(prov, indent=2) + "\n", encoding="utf-8")
PY

mkdir -p "$(dirname "$OUT_FILE")"
COPYFILE_DISABLE=1 tar -C "$STAGE_DIR" -czf "$OUT_FILE" fidont-pi-bundle
ls -lh "$OUT_FILE"
echo "Created bundle: $OUT_FILE"

# 2. Lightweight cross-platform attestation & management tools archive (fidont-tools.tar.gz)
TOOLS_DIR="${STAGE_DIR}/fidont-tools"
mkdir -p "${TOOLS_DIR}"
populate_tools_and_certs "${TOOLS_DIR}"

if [[ -n "$PREBUILT_DIR" ]]; then
  for bf in fidont-provision-store-linux-arm64 fidont-provision-store-linux-amd64; do
    if [[ -f "${PREBUILT_DIR}/${bf}" ]]; then
      install -m 0755 "${BUNDLE_DIR}/bin/${bf}" "${TOOLS_DIR}/bin/${bf}"
    fi
  done
fi
cp "${REPO_ROOT}/README.md" "${TOOLS_DIR}/README.md"
"${PYTHON_BIN}" - "${SCRIPT_DIR}" "${BUNDLE_DIR}" "${TOOLS_DIR}" <<'PYTHON'
import json, pathlib, sys
runner, bundle, tools = map(pathlib.Path, sys.argv[1:])
sys.path.insert(0, str(runner / "scripts"))
from release_provenance import bundle_inventory
prov = json.loads((bundle / "BUILD_PROVENANCE.json").read_text())
prov.pop("application", None)
prov.pop("fidont_pi_arm64_sha256", None)
prov.update(target_arch="multi", artifacts=bundle_inventory(tools))
(tools / "BUILD_PROVENANCE.json").write_text(json.dumps(prov, indent=2) + "\n")
PYTHON

mkdir -p "$(dirname "$TOOLS_OUT_FILE")"
COPYFILE_DISABLE=1 tar -C "$STAGE_DIR" -czf "$TOOLS_OUT_FILE" fidont-tools
ls -lh "$TOOLS_OUT_FILE"
echo "Created tools archive: $TOOLS_OUT_FILE"
