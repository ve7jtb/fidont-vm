#!/usr/bin/env bash
# Package self-contained FIDOn't Raspberry Pi 5 / Pi 3B+ bundle (fidont-pi-bundle.tar.gz)
# and lightweight cross-platform attestation & management tools archive (fidont-tools.tar.gz).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OPENSK_ROOT="${OPENSK_ROOT:-/Users/jbradley/AntiGravity project/OpenSK}"
OUT_FILE="${1:-/Users/jbradley/AntiGravity project/fidont-pi-bundle.tar.gz}"
TOOLS_OUT_FILE="${2:-$(dirname "$OUT_FILE")/fidont-tools.tar.gz}"

PYTHON_BIN="${OPENSK_ROOT}/.venv/bin/python"
if [[ ! -x "${PYTHON_BIN}" ]]; then
  PYTHON_BIN="python3"
fi

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

populate_tools_and_certs() {
  local dest="$1"
  mkdir -p "${dest}/tools" "${dest}/bin"

  if [[ -d "${OPENSK_ROOT}/tools" ]]; then
    for tf in configure.py authenticator_config.py gen_key_materials.sh; do
      if [[ -f "${OPENSK_ROOT}/tools/${tf}" ]]; then
        cp "${OPENSK_ROOT}/tools/${tf}" "${dest}/tools/"
      fi
    done
    chmod +x "${dest}/tools/gen_key_materials.sh" 2>/dev/null || true
    if [[ -d "${OPENSK_ROOT}/tools/openssl" ]]; then
      rsync -a --exclude '.DS_Store' "${OPENSK_ROOT}/tools/openssl/" "${dest}/tools/openssl/"
    fi
  fi

  cat > "${dest}/tools/requirements.txt" <<'REQ'
colorama
cryptography
fido2
hid
tqdm
REQ

  for cdir in crypto_data_mldsa44_p256 crypto_data_p521 crypto_data_mldsa44 crypto_data_mldsa65 crypto_data_mldsa87; do
    if [[ -d "${OPENSK_ROOT}/${cdir}" ]]; then
      rsync -a --exclude '.DS_Store' "${OPENSK_ROOT}/${cdir}/" "${dest}/${cdir}/"
    fi
  done

  # Pre-encode ckey.cbor + fidont_cert.der for classical P-256 and P-521 directories
  # so fidont-provision-store works offline inside minimal VMs without Python or OpenSSL.
  "${PYTHON_BIN}" - "${dest}" <<'PY'
import pathlib, sys
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fido2 import cbor

root = pathlib.Path(sys.argv[1])
for subdir in ("crypto_data_mldsa44_p256", "crypto_data_p521"):
    d = root / subdir
    key_path = d / "fidont.key"
    cert_path = d / "fidont_cert.pem"
    if not (key_path.is_file() and cert_path.is_file()):
        continue
    priv = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    (d / "fidont_cert.der").write_bytes(cert.public_bytes(serialization.Encoding.DER))
    if isinstance(priv, ec.EllipticCurvePrivateKey):
        if isinstance(priv.curve, ec.SECP256R1):
            raw_scalar = priv.private_numbers().private_value.to_bytes(32, "big")
            (d / "ckey.cbor").write_bytes(raw_scalar)
        elif isinstance(priv.curve, ec.SECP384R1):
            raw_scalar = priv.private_numbers().private_value.to_bytes(48, "big")
            (d / "ckey.cbor").write_bytes(cbor.encode([-35, raw_scalar]))
        elif isinstance(priv.curve, ec.SECP521R1):
            raw_scalar = priv.private_numbers().private_value.to_bytes(66, "big")
            (d / "ckey.cbor").write_bytes(cbor.encode([-36, raw_scalar]))
PY

  if [[ -d "${OPENSK_ROOT}/crypto_data_enterprise" ]]; then
    mkdir -p "${dest}/crypto_data_enterprise"
    cp "${OPENSK_ROOT}/crypto_data_enterprise/"enterprise_root_ca*.pem "${dest}/crypto_data_enterprise/" 2>/dev/null || true
    cp "${OPENSK_ROOT}/crypto_data_enterprise/gen_enterprise_key.py" "${dest}/crypto_data_enterprise/" 2>/dev/null || true
    cp "${OPENSK_ROOT}/crypto_data_enterprise/fidont_ext.cnf" "${dest}/crypto_data_enterprise/" 2>/dev/null || true
  fi

  if [[ -d "${REPO_ROOT}/metadata" ]]; then
    rsync -a --exclude '.DS_Store' "${REPO_ROOT}/metadata/" "${dest}/metadata/"
  fi

  if [[ -f "${REPO_ROOT}/bin/fidont-vm" ]]; then
    cp "${REPO_ROOT}/bin/fidont-vm" "${dest}/bin/fidont-vm"
    chmod +x "${dest}/bin/fidont-vm"
  fi
}

# 1. Full Raspberry Pi & offline build bundle (fidont-pi-bundle.tar.gz)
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

populate_tools_and_certs "${BUNDLE_DIR}"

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

# 2. Lightweight cross-platform attestation & management tools archive (fidont-tools.tar.gz)
TOOLS_DIR="${STAGE_DIR}/fidont-tools"
mkdir -p "${TOOLS_DIR}"
populate_tools_and_certs "${TOOLS_DIR}"

if [[ -d "${SCRIPT_DIR}/bin" ]]; then
  for bf in fidont-provision-store fidont-provision-store-darwin-arm64 fidont-provision-store-darwin-x64 fidont-provision-store-linux-arm64 fidont-provision-store-linux-amd64; do
    if [[ -f "${SCRIPT_DIR}/bin/${bf}" ]]; then
      cp "${SCRIPT_DIR}/bin/${bf}" "${TOOLS_DIR}/bin/${bf}"
      chmod +x "${TOOLS_DIR}/bin/${bf}"
    fi
  done
fi
cp "${REPO_ROOT}/README.md" "${TOOLS_DIR}/README.md"

mkdir -p "$(dirname "$TOOLS_OUT_FILE")"
COPYFILE_DISABLE=1 tar -C "$STAGE_DIR" -czf "$TOOLS_OUT_FILE" fidont-tools
ls -lh "$TOOLS_OUT_FILE"
echo "Created tools archive: $TOOLS_OUT_FILE"
