#!/usr/bin/env bash
# Package a self-contained FIDOn't Raspberry Pi 5 / Pi 3B+ bundle tarball.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OPENSK_ROOT="${OPENSK_ROOT:-/Users/jbradley/AntiGravity project/OpenSK}"
OUT_FILE="${1:-/Users/jbradley/AntiGravity project/fidont-pi-bundle.tar.gz}"

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

BUNDLE_DIR="${STAGE_DIR}/fidont-pi-bundle"
mkdir -p "${BUNDLE_DIR}/pi-runner" "${BUNDLE_DIR}/libraries"

rsync -a \
  --exclude 'target/' \
  --exclude '.DS_Store' \
  "${SCRIPT_DIR}/" "${BUNDLE_DIR}/pi-runner/"

rsync -a \
  --exclude 'target/' \
  --exclude '.git/' \
  --exclude '.DS_Store' \
  "${OPENSK_ROOT}/libraries/" "${BUNDLE_DIR}/libraries/"

# Point staged Cargo.toml at bundled ../libraries/* so offline/remote bundle builds don't need git fetch
python3 - "${BUNDLE_DIR}/pi-runner/Cargo.toml" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
txt = p.read_text(encoding="utf-8")
txt = txt.replace('opensk = { git = "https://github.com/ve7jtb/OpenSK.git", branch = "develop",', 'opensk = { path = "../libraries/opensk",')
txt = txt.replace('sk-cbor = { git = "https://github.com/ve7jtb/OpenSK.git", branch = "develop" }', 'sk-cbor = { path = "../libraries/cbor" }')
txt = txt.replace('ml-dsa = { git = "https://github.com/ve7jtb/OpenSK.git", branch = "develop",', 'ml-dsa = { path = "../libraries/ml-dsa",')
txt = txt.replace('ml-dsa = { git = "https://github.com/ve7jtb/OpenSK.git", branch = "develop" }', 'ml-dsa = { path = "../libraries/ml-dsa" }')
p.write_text(txt, encoding="utf-8")
PY
rm -f "${BUNDLE_DIR}/pi-runner/Cargo.lock"

if [[ -d "${OPENSK_ROOT}/tools" ]]; then
  mkdir -p "${BUNDLE_DIR}/tools"
  cp "${OPENSK_ROOT}/tools/configure.py" "${BUNDLE_DIR}/tools/" 2>/dev/null || true
fi
for cdir in crypto_data_p521 crypto_data_mldsa44 crypto_data_mldsa65 crypto_data_mldsa87; do
  if [[ -d "${OPENSK_ROOT}/${cdir}" ]]; then
    rsync -a --exclude '.DS_Store' "${OPENSK_ROOT}/${cdir}/" "${BUNDLE_DIR}/${cdir}/"
  fi
done
if [[ -d "${OPENSK_ROOT}/crypto_data_enterprise" ]]; then
  mkdir -p "${BUNDLE_DIR}/crypto_data_enterprise"
  cp "${OPENSK_ROOT}/crypto_data_enterprise/"enterprise_root_ca*.pem "${BUNDLE_DIR}/crypto_data_enterprise/" 2>/dev/null || true
  cp "${OPENSK_ROOT}/crypto_data_enterprise/gen_enterprise_key.py" "${BUNDLE_DIR}/crypto_data_enterprise/" 2>/dev/null || true
fi
if [[ -d "${REPO_ROOT}/metadata" ]]; then
  rsync -a --exclude '.DS_Store' "${REPO_ROOT}/metadata/" "${BUNDLE_DIR}/metadata/"
fi

if [[ -d "${SCRIPT_DIR}/bin" ]]; then
  rsync -a "${SCRIPT_DIR}/bin/" "${BUNDLE_DIR}/bin/"
  chmod +x "${BUNDLE_DIR}/bin/"* 2>/dev/null || true
fi
cp "${SCRIPT_DIR}/install-pi5.sh" "${BUNDLE_DIR}/install-pi5.sh"
chmod +x "${BUNDLE_DIR}/install-pi5.sh" "${BUNDLE_DIR}/pi-runner/install-pi5.sh" "${BUNDLE_DIR}/pi-runner/scripts/fidont-usb-gadget.sh"
cp "${REPO_ROOT}/README.md" "${BUNDLE_DIR}/README.md"

mkdir -p "$(dirname "$OUT_FILE")"
COPYFILE_DISABLE=1 tar -C "$STAGE_DIR" -czf "$OUT_FILE" fidont-pi-bundle

ls -lh "$OUT_FILE"
echo "Created bundle: $OUT_FILE"
