#!/usr/bin/env bash
# Package a self-contained FIDOn't Raspberry Pi 5 bundle tarball.
#
# Usage:
#   ./package-bundle.sh [output-tar-gz]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OPENSK_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_FILE="${1:-/Users/jbradley/AntiGravity project/fidont-pi-bundle.tar.gz}"

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

BUNDLE_DIR="${STAGE_DIR}/fidont-pi-bundle"
mkdir -p "${BUNDLE_DIR}/pi-runner" "${BUNDLE_DIR}/libraries"

# Copy pi-runner (excluding build artifacts)
rsync -a \
  --exclude 'target/' \
  --exclude '.DS_Store' \
  "${SCRIPT_DIR}/" "${BUNDLE_DIR}/pi-runner/"

# Copy required OpenSK libraries (excluding build artifacts and .git)
rsync -a \
  --exclude 'target/' \
  --exclude '.git/' \
  --exclude '.DS_Store' \
  "${OPENSK_ROOT}/libraries/" "${BUNDLE_DIR}/libraries/"

# Include provisioning helper & metadata/crypto_data if present
if [[ -d "${OPENSK_ROOT}/tools" ]]; then
  mkdir -p "${BUNDLE_DIR}/tools"
  cp "${OPENSK_ROOT}/tools/configure.py" "${BUNDLE_DIR}/tools/" 2>/dev/null || true
fi
if [[ -d "${OPENSK_ROOT}/metadata" ]]; then
  rsync -a --exclude '.DS_Store' "${OPENSK_ROOT}/metadata/" "${BUNDLE_DIR}/metadata/"
fi

# Top-level convenience entrypoints (and prebuilt aarch64 binary if present)
if [[ -d "${SCRIPT_DIR}/bin" ]]; then
  rsync -a "${SCRIPT_DIR}/bin/" "${BUNDLE_DIR}/bin/"
  chmod +x "${BUNDLE_DIR}/bin/"* 2>/dev/null || true
fi
cp "${SCRIPT_DIR}/install-pi5.sh" "${BUNDLE_DIR}/install-pi5.sh"
chmod +x "${BUNDLE_DIR}/install-pi5.sh" "${BUNDLE_DIR}/pi-runner/install-pi5.sh" "${BUNDLE_DIR}/pi-runner/scripts/fidont-usb-gadget.sh"
cp "${SCRIPT_DIR}/README.md" "${BUNDLE_DIR}/README.md"

mkdir -p "$(dirname "$OUT_FILE")"
tar -C "$STAGE_DIR" -czf "$OUT_FILE" fidont-pi-bundle

ls -lh "$OUT_FILE"
echo "Created bundle: $OUT_FILE"
