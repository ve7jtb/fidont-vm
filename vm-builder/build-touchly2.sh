#!/usr/bin/env bash
set -eEuo pipefail
export PATH="$HOME/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"

# Run as the build user on Touchly2 or an ARM64 Linux UTM guest. Only image mounting and optional deployment use sudo.
builder=$(realpath "${BASH_SOURCE[0]}")
root="$HOME/fidont-builds"
keep_intermediates=false
public_tests=
deploy=false
mac_utm=false
images=true
native_only=false
allow_unverified_base=false
base_verified=false
while [[ $# -gt 0 ]]; do
  case "$1" in
    --public-tests) public_tests=$(realpath "${2:?Node distribution directory required}"); shift ;;
    --keep-intermediates) keep_intermediates=true ;;
    --mac-utm) mac_utm=true ;;
    --deploy) deploy=true ;;
    --native-only) native_only=true; images=false ;;
    --binaries-only) images=false ;;
    --allow-unverified-base) allow_unverified_base=true ;;
    -*) echo "Unknown option: $1" >&2; exit 2 ;;
    *) break ;;
  esac
  shift
done
# Keep host selection independent of the target architecture.
if $mac_utm; then
  if $deploy || $allow_unverified_base; then
    echo "Mac UTM builds require verified inputs and cannot deploy" >&2
    exit 2
  fi
  if [[ $(uname -sm) != "Linux aarch64" ]]; then
    echo "Run --mac-utm inside an ARM64 Linux guest" >&2
    exit 2
  fi
  if $images && [[ -z $public_tests ]]; then
    public_tests="$root/runtime"
  fi
fi
if [[ $# != 1 || ! -f "$1" || $EUID == 0 ]]; then
  echo "Usage: $0 [--deploy | --mac-utm] [--public-tests NODE_DIR] [--keep-intermediates] [--native-only|--binaries-only] [--allow-unverified-base] SOURCE.tar.gz (as build user)" >&2
  exit 2
fi
if $mac_utm; then
  umask 077
  tools=(rustup cargo gcc strip)
  if ! $native_only; then tools+=(x86_64-linux-gnu-gcc x86_64-linux-gnu-strip); fi
  if $images; then
    tools+=(losetup qemu-img sfdisk mcopy mkfs.vfat mke2fs xz)
    for cpu in arm64 x64; do
      runtime="$public_tests/node-v24.22.0-linux-$cpu"
      if [[ ! -x "$runtime/bin/node" || ! -s "$runtime.tar.xz" ]]; then
        echo "Missing Linux Node runtime or license archive: $runtime" >&2
        exit 1
      fi
    done
  fi
  for tool in "${tools[@]}"; do
    command -v "$tool" >/dev/null || { echo "Missing build tool: $tool" >&2; exit 1; }
  done
fi
mkdir -p "$root"/{runs,cache,inputs}
exec 9>"$root/build.lock"
flock 9
# Reserve enough free space for scratch and output before creating a run.
if $images; then
  python3 -I - "$root" <<'SPACE'
import os, shutil, sys
free = shutil.disk_usage(sys.argv[1]).free / 2**30
minimum = int(os.getenv("FIDONT_MIN_FREE_GIB", "10"))
warning = int(os.getenv("FIDONT_WARN_FREE_GIB", "20"))
if not 0 < minimum <= warning:
    raise SystemExit("Expected 0 < FIDONT_MIN_FREE_GIB <= FIDONT_WARN_FREE_GIB")
if free < minimum:
    raise SystemExit(f"Insufficient VM build space: {free:.1f} GiB free, need {minimum} GiB")
if free < warning:
    print(f"WARNING: low VM build space ({free:.1f} GiB free)", file=sys.stderr)
SPACE
fi
run=$(mktemp -d "$root/runs/$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")
echo "Build directory: $run"
if $images; then
  # Freeze all inputs before compiling. The converter reads only these copies.
  mkdir "$run/base"
  bases=${FIDONT_BASE_DIR:-$root/inputs}
  if [[ -f "$bases/BASE_IMAGES.sha256" ]]; then
    cp "$bases/BASE_IMAGES.sha256" "$run/base/"
    base_verified=true
  elif ! $allow_unverified_base; then
    echo "ERROR: Missing $bases/BASE_IMAGES.sha256" >&2
    exit 1
  fi
  for arch in arm64 amd64; do
    image="fidont-ctap23-$arch.qcow2"
    cp --reflink=auto "$bases/$image" "$run/base/$image"
    chmod 0400 "$run/base/$image"
    if $base_verified; then
      (cd "$run/base" && grep -E "^[0-9a-fA-F]{64} [ *](\./)?fidont-ctap23-${arch}\.qcow2$" BASE_IMAGES.sha256 | sha256sum -c -)
    fi
    (cd "$run/base" && sha256sum "$image" > "$arch.sha256")
  done
fi

out="$run/out"
mkdir "$run/source" "$out"
cp "$1" "$run/source.tar.gz"
(cd "$run" && sha256sum source.tar.gz > source.sha256)
tar -C "$run/source" -xzf "$run/source.tar.gz"
cd "$run/source/fidont-pi-bundle/pi-runner"
cmp "$builder" ../vm-builder/build-touchly2.sh || { echo "Builder differs from source bundle" >&2; exit 1; }
export PYTHONDONTWRITEBYTECODE=1
export CARGO_TARGET_DIR="$root/cache"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc
rustup show

# Validate incoming BUILD_PROVENANCE.json against extracted Cargo.toml / Cargo.lock / rust-toolchain.toml BEFORE compiling
python3 - "$run/source/fidont-pi-bundle/BUILD_PROVENANCE.json" "$PWD" <<'PY'
import hashlib, json, pathlib, sys, tomllib
prov_path = pathlib.Path(sys.argv[1])
pi_runner = pathlib.Path(sys.argv[2])
ct = tomllib.loads((pi_runner / "Cargo.toml").read_text(encoding="utf-8"))
tc_path = pi_runner / "rust-toolchain.toml"
tc = tomllib.loads(tc_path.read_text(encoding="utf-8")) if tc_path.is_file() else {}
expected = {
    "fidont_vm_version": ct.get("package", {}).get("version", ""),
    "opensk_commit": ct.get("dependencies", {}).get("opensk", {}).get("rev", ""),
    "rust_toolchain": tc.get("toolchain", {}).get("channel", ""),
    "cargo_lock_sha256": hashlib.sha256((pi_runner / "Cargo.lock").read_bytes()).hexdigest(),
}
if not prov_path.is_file():
    raise SystemExit("Missing source BUILD_PROVENANCE.json")
prov = json.loads(prov_path.read_text(encoding="utf-8"))
for k, exp in expected.items():
    if not exp or prov.get(k) != exp:
        raise SystemExit(f"ERROR: Incoming BUILD_PROVENANCE.json mismatch on {k}")
if not prov.get("fidont_vm_commit"):
    raise SystemExit("ERROR: Incoming BUILD_PROVENANCE.json missing fidont_vm_commit")
inventory = {}
for f in prov_path.parent.rglob("*"):
    if f.is_symlink():
        raise SystemExit(f"Unexpected link in source bundle: {f}")
    if f.is_file() and f != prov_path:
        with f.open("rb") as stream:
            inventory[f.relative_to(prov_path.parent).as_posix()] = {
                "size_bytes": f.stat().st_size, "sha256": hashlib.file_digest(stream, "sha256").hexdigest()
            }
sys.path.insert(0, str(pi_runner / "scripts"))
from release_provenance import inventory_digest, vendor_digest, builder_inventory_digest
if builder_inventory_digest(inventory) != prov.get("builder_sha256"):
    raise SystemExit("Builder inventory mismatch")
if vendor_digest(inventory) != prov.get("vendor_sha256"):
    raise SystemExit("Offline dependency inventory mismatch")
if inventory_digest(inventory) != prov.get("source_sha256") or type(prov.get("source_dirty")) is not bool:
    raise SystemExit("Missing or inconsistent source identity")
if inventory != prov.get("artifacts"):
    raise SystemExit("Source bundle inventory does not match BUILD_PROVENANCE.json")
PY

EXPECTED_VERSION=$(python3 -c 'import tomllib, pathlib; print(tomllib.loads(pathlib.Path("Cargo.toml").read_text())["package"]["version"])')
EXPECTED_OPENSK_COMMIT=$(python3 -c 'import tomllib, pathlib; print(tomllib.loads(pathlib.Path("Cargo.toml").read_text()).get("dependencies", {}).get("opensk", {}).get("rev", ""))')
EXPECTED_RUST_TOOLCHAIN=$(python3 -c 'import tomllib, pathlib; p = pathlib.Path("rust-toolchain.toml"); print(tomllib.loads(p.read_text()).get("toolchain", {}).get("channel", "") if p.is_file() else "")')
EXPECTED_FIDONT_COMMIT=$(python3 - "$run/source/fidont-pi-bundle/BUILD_PROVENANCE.json" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
print(json.loads(p.read_text(encoding="utf-8")).get("fidont_vm_commit", "") if p.is_file() else "")
PY
)
echo "==> Building fidont-pi v${EXPECTED_VERSION} (fidont=${EXPECTED_FIDONT_COMMIT:0:12}, opensk=${EXPECTED_OPENSK_COMMIT:0:12})..."

build_target() {
  local arch=$1 target=$2 stripper=$3
  cargo build --release --locked --offline --bin fidont-pi --bin fidont-provision-store --bin fidont-test --target "$target"
  mkdir -p "$run/qualification"
  "$stripper" --strip-unneeded -o "$run/qualification/fidont-test-$arch" "$CARGO_TARGET_DIR/$target/release/fidont-test"
  "$stripper" --strip-unneeded -o "$out/fidont-pi-$arch" "$CARGO_TARGET_DIR/$target/release/fidont-pi"
  "$stripper" --strip-unneeded -o "$out/fidont-provision-store-linux-$arch" "$CARGO_TARGET_DIR/$target/release/fidont-provision-store"
}
build_target arm64 aarch64-unknown-linux-gnu strip
if ! $native_only; then
  build_target amd64 x86_64-unknown-linux-gnu x86_64-linux-gnu-strip
fi

# Verify compiled build identity in every built fidont-pi binary before deploying or packaging
python3 - "$out" "$EXPECTED_VERSION" "$EXPECTED_FIDONT_COMMIT" "$EXPECTED_OPENSK_COMMIT" "$EXPECTED_RUST_TOOLCHAIN" <<'PY'
import json, pathlib, subprocess, sys
out_dir, exp_ver, exp_fc, exp_oc, exp_tc = sys.argv[1:6]
out_path = pathlib.Path(out_dir)

sys.path.insert(0, str(pathlib.Path.cwd() / "scripts"))
from release_provenance import verify_binary, source_digest, vendor_tree, verify_helper
expected = dict(vendor_sha256=vendor_tree(pathlib.Path.cwd()), source_sha256=source_digest(pathlib.Path.cwd().parent), fidont_vm_version=exp_ver, fidont_vm_commit=exp_fc,
                opensk_commit=exp_oc, rust_toolchain=exp_tc)
arm64_bin = out_path / "fidont-pi-arm64"
identity = verify_binary(arm64_bin, expected, "arm64")
cli = subprocess.check_output([str(arm64_bin), "--build-info"], text=True)
if json.loads(cli) != identity:
    raise SystemExit("ARM64 --build-info differs from compiled marker")
amd64_bin = out_path / "fidont-pi-amd64"
if amd64_bin.is_file():
    verify_binary(amd64_bin, expected, "amd64")
for arch in ("arm64", "amd64"):
    helper = out_path / f"fidont-provision-store-linux-{arch}"
    if helper.exists():
        verify_helper(helper.read_bytes(), expected, arch)
print("==> Verified compiled build identity for built fidont-pi binaries.")
PY

GADGET_SH="$PWD/scripts/fidont-usb-gadget.sh"

BASE_META_JSON="$run/base_images.json"
echo "{}" > "$BASE_META_JSON"

if $images; then
cleanup_mount() {
  if [[ -n ${LOOP:-} ]]; then
    if mountpoint -q "$MNT"; then sudo umount "$MNT" || return; fi
    sudo losetup -d "$LOOP"
  fi
}
LOOP=""
trap cleanup_mount EXIT
for ARCH in arm64 amd64; do
  echo "==> [3/3] Verifying and updating ${ARCH} systemd-boot VM image..."
  BASE_IMG="$run/base/fidont-ctap23-${ARCH}.qcow2"
  (cd "$run/base" && sha256sum -c "$ARCH.sha256")
  BASE_SHA=$(cut -d ' ' -f1 "$run/base/$ARCH.sha256")
  RAW="$run/disk-${ARCH}.raw"
  MNT="$run/mnt-${ARCH}"
  qemu-img convert -f qcow2 -O raw "$BASE_IMG" "$RAW"
  (cd "$run/base" && sha256sum -c "$ARCH.sha256")
  LOOP=$(sudo losetup -fP --show "$RAW")
  mkdir "$MNT"
  sudo mount "${LOOP}p2" "$MNT"

  if sudo test -f "$MNT/root/.ssh/authorized_keys"; then
    echo "ERROR: Unexpected /root/.ssh/authorized_keys in ${ARCH} base image!" >&2
    exit 1
  fi
  sudo rm -f "$MNT/root/.bash_history" "$MNT/var/lib/fidont/"*.tmp
  # A deleted canary must never reach any sector of the distribution disk.
  canary="fidont-deleted-$(cat /proc/sys/kernel/random/uuid)"
  echo "$canary" | sudo tee "$MNT/var/lib/fidont/.release-canary" >/dev/null
  sudo sync
  sudo unlink "$MNT/var/lib/fidont/.release-canary"
  sudo chmod 0700 "$MNT/var/lib/fidont"
  if sudo test -f "$MNT/var/lib/fidont/store.bin"; then
    sudo chmod 0600 "$MNT/var/lib/fidont/store.bin"
  fi
  # Bind the issuer inside the disposable guest only. Reopen without any
  # override, using the same profile lookup as the running authenticator.
  helper="$out/fidont-provision-store-linux-arm64"
  guest_store="$MNT/var/lib/fidont/store.bin"
  if sudo test -e "$MNT/var/lib/fidont/scp_keys.bin"; then
    echo "Refusing to distribute a preinitialized SCP identity" >&2
    exit 1
  fi
  sudo "$helper" --export-release-store "$guest_store" "$guest_store.clean"
  sudo mv -T "$guest_store.clean" "$guest_store"
  echo seeded | sudo tee "$MNT/var/lib/fidont/store.initialize" >/dev/null
  sudo "$helper" --store "$guest_store" \
    --classical-key-cbor ../crypto_data_p521/ckey.cbor \
    --classical-cert-der ../crypto_data_p521/fidont_cert.der \
    --batch-cert-der ../crypto_data_mldsa87/fidont_cert.der \
    --enterprise-cert-der ../crypto_data_enterprise/fidont_cert.der \
    --root-pem ../crypto_data_enterprise/enterprise_root_ca_rsa4096.pem
  sudo "$helper" --vm-mtc "$guest_store" > "$run/$ARCH.mtc"
  sudo "$helper" --vm-metadata "$guest_store" | python3 -B scripts/vm_metadata.py --mtc-evidence "$run/$ARCH.mtc"
  GUEST_KVER=$(ls -1 "$MNT/lib/modules")
  bash ../vm-builder/check-trixie.sh "$MNT" "$ARCH" "$GUEST_KVER" --inventory > "$run/$ARCH.packages"

  sudo install -m 0755 "$out/fidont-pi-${ARCH}" "$MNT/usr/local/bin/fidont-pi"
  sudo install -m 0755 "$out/fidont-provision-store-linux-${ARCH}" "$MNT/usr/local/bin/fidont-provision-store"
  sudo install -m 0755 "$GADGET_SH" "$MNT/usr/local/bin/fidont-usb-gadget.sh"

  sudo python3 -I scripts/deploy_state.py guest-units "$MNT"
  sudo "$helper" --validate-release-store "$guest_store"
  # Rebuild from live files only. Never convert the previously used disk.
  stage="$run/repack-$ARCH"
  mkdir -p "$stage"/{root,esp}
  extra=()
  if sudo test -L "$MNT/lib64"; then extra+=(lib64); fi
  # Carry the OS and package database, never user, backup or runtime trees.
  sudo tar -C "$MNT" --xattrs --acls --one-file-system \
    --exclude=etc/machine-id --exclude=etc/ssh/ssh_host_\* --exclude=etc/hostid \
    --exclude=etc/NetworkManager/system-connections --exclude=etc/wpa_supplicant/\*.conf \
    --exclude=var/lib/systemd/random-seed --exclude=var/lib/systemd/credential.secret \
    --exclude=var/lib/systemd/timesync --exclude=var/lib/systemd/coredump \
    --exclude=\*.bak --exclude=\*~ --exclude=store.bin --exclude=scp_keys.bin \
    -cf - bin boot etc lib sbin usr var/lib/dpkg var/lib/pam var/lib/systemd "${extra[@]}" \
    | sudo tar --xattrs --acls -C "$stage/root" -xf -
  # networkd runs unprivileged. A private build umask must not hide public guest files.
  sudo chmod 0644 "$stage/root/etc/hosts" "$stage/root/etc/systemd/network/20-wired.network" \
    "$stage/root/etc/systemd/system/"{fidont-pi,fidont-usb-gadget,virtualhere}.service
  sudo install -d -m 0755 "$stage/root"/{dev,home,media,mnt,opt,proc,run,srv,sys,var/{backups,cache,local,log,mail,opt,spool,lib/dbus}}
  sudo install -d -m 0700 "$stage/root/root"
  sudo install -d -m 1777 "$stage/root"/{tmp,var/tmp}
  sudo ln -s /run "$stage/root/var/run"
  sudo ln -s /run/lock "$stage/root/var/lock"
  sudo install -m 0444 /dev/null "$stage/root/etc/machine-id"
  sudo ln -s /etc/machine-id "$stage/root/var/lib/dbus/machine-id"
  sudo install -d -m 0700 "$stage/root/var/lib/fidont"
  sudo install -m 0600 "$guest_store" "$MNT/var/lib/fidont/store.initialize" "$stage/root/var/lib/fidont/"
  if [[ -n $public_tests ]]; then
    bash ../vm-builder/qualification/install-rust-tests.sh "$run" "$stage/root" "$ARCH" "$public_tests"
  fi
  sudo umount "$MNT"
  sudo losetup -d "$LOOP"
  LOOP=""
  rmdir "$MNT"
  # Same GPT layout and labels as build-vm-image.sh.
  mcopy -s -i "$RAW@@1048576" ::/EFI ::/loader ::/vmlinuz ::/initrd.img "$stage/esp/"
  truncate -s 128M "$stage/esp.img"
  mkfs.vfat -F 32 -s 1 -n EFI "$stage/esp.img"
  mcopy -s -i "$stage/esp.img" "$stage/esp/"* ::/
  truncate -s 1024M "$stage/root.img"
  sudo mke2fs -q -t ext4 -L fidont-root -d "$stage/root" "$stage/root.img"
  RAW="$stage/distribution.raw"
  truncate -s 1168M "$RAW"
  sfdisk --quiet "$RAW" <<'GPT'
label: gpt
unit: sectors
first-lba: 2048

start=2048, size=262144, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name="EFI"
start=264192, size=2097152, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="rootfs"
GPT
  dd if="$stage/esp.img" of="$RAW" bs=1M seek=1 conv=notrunc status=none
  dd if="$stage/root.img" of="$RAW" bs=1M seek=129 conv=notrunc status=none
  if LC_ALL=C grep -aFq "$canary" "$RAW"; then
    echo "Deleted data survived disk rebuild" >&2
    exit 1
  else
    test "$?" = 1
  fi

  qemu-img convert -c -f raw -O qcow2 "$RAW" "$out/fidont-ctap23-${ARCH}.qcow2"
  qemu-img convert -f raw -O vmdk "$RAW" "$out/fidont-ctap23-${ARCH}.vmdk"
  qemu-img convert -f raw -O vmdk -o subformat=streamOptimized "$RAW" "$out/fidont-ctap23-${ARCH}-stream.vmdk"
  xz -T0 -k -f "$out/fidont-ctap23-${ARCH}.qcow2"
  mv "$out/fidont-ctap23-${ARCH}.qcow2.xz" "$out/FIDOnt-CTAP23-${ARCH}.qcow2.xz"
  qemu-img check "$out/fidont-ctap23-${ARCH}.qcow2"
  xz -t "$out/FIDOnt-CTAP23-${ARCH}.qcow2.xz"

  python3 - "$BASE_META_JSON" "$ARCH" "$BASE_SHA" "$GUEST_KVER" "$base_verified" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
data = json.loads(p.read_text())
data[sys.argv[2]] = {"base_image_sha256": sys.argv[3], "guest_kernel": sys.argv[4], "verified": sys.argv[5] == "true"}
p.write_text(json.dumps(data, indent=2) + "\n")
PY
done
fi

# Generate artifact-specific BUILD_PROVENANCE.json using extracted Cargo config as authoritative
python3 - "$run/source/fidont-pi-bundle/BUILD_PROVENANCE.json" "$PWD" "$out" "$BASE_META_JSON" <<'PY'
import datetime, hashlib, json, pathlib, sys, tomllib
src_prov_path = pathlib.Path(sys.argv[1])
pi_runner = pathlib.Path(sys.argv[2])
out_dir = pathlib.Path(sys.argv[3])
base_meta = json.loads(pathlib.Path(sys.argv[4]).read_text())

prov = json.loads(src_prov_path.read_text()) if src_prov_path.is_file() else {}
ct = tomllib.loads((pi_runner / "Cargo.toml").read_text())
tc_path = pi_runner / "rust-toolchain.toml"
tc = tomllib.loads(tc_path.read_text()) if tc_path.is_file() else {}
lock_sha = hashlib.sha256((pi_runner / "Cargo.lock").read_bytes()).hexdigest()

artifacts = {}
for f in sorted(out_dir.iterdir()):
    if f.is_file() and f.name != "BUILD_PROVENANCE.json":
        h = hashlib.sha256()
        with f.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        artifacts[f.name] = {"sha256": h.hexdigest(), "size_bytes": f.stat().st_size}

with (out_dir.parent / "source.tar.gz").open("rb") as stream:
    source_sha = hashlib.file_digest(stream, "sha256").hexdigest()
packages = {}
for arch in base_meta:
    packages[arch] = [row.split("\t")[1:] for row in
                      (out_dir.parent / f"{arch}.packages").read_text().splitlines()]
out_prov = {
    "debian_packages": packages,
    "schema_version": 2,
    "vendor_sha256": prov["vendor_sha256"],
    "source_archive_sha256": source_sha,
    "fidont_vm_version": ct.get("package", {}).get("version", ""),
    "builder_sha256": prov["builder_sha256"],
    "source_sha256": prov["source_sha256"], "source_dirty": prov["source_dirty"],
    "fidont_vm_commit": prov.get("fidont_vm_commit", ""),
    "opensk_commit": ct.get("dependencies", {}).get("opensk", {}).get("rev", ""),
    "rust_toolchain": tc.get("toolchain", {}).get("channel", ""),
    "cargo_lock_sha256": lock_sha,
    "built_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "base_images": base_meta,
    "artifacts": artifacts,
}
sys.path.insert(0, str(pi_runner / "scripts"))
from release_provenance import verify_binary, TARGETS, verify_helper
out_prov["helpers"] = {
    arch: verify_helper((out_dir / f"fidont-provision-store-linux-{arch}").read_bytes(), out_prov, arch)
    for arch in TARGETS if f"fidont-provision-store-linux-{arch}" in artifacts
}
out_prov["applications"] = {
    arch: verify_binary(out_dir / f"fidont-pi-{arch}", out_prov, arch)
    for arch in TARGETS if f"fidont-pi-{arch}" in artifacts
}
(out_dir / "BUILD_PROVENANCE.json").write_text(json.dumps(out_prov, indent=2) + "\n")
PY

sync -f "$run"
(cd "$run" && sha256sum -c source.sha256)
python3 - "$out" "$native_only" "$images" "$allow_unverified_base" <<'PY'
from pathlib import Path
import sys
sys.path.insert(0, "scripts")
import json
from release_provenance import verify_outputs, source_digest, vendor_tree, builder_digest
source = json.loads(Path("../BUILD_PROVENANCE.json").read_text())
source.update(builder_sha256=builder_digest(Path.cwd().parent), source_sha256=source_digest(Path.cwd().parent), vendor_sha256=vendor_tree(Path.cwd()))
verify_outputs(Path(sys.argv[1]), sys.argv[2] == "true", sys.argv[3] == "true", source, sys.argv[4] == "true")
PY
cmp "$builder" ../vm-builder/build-touchly2.sh
echo "All requested outputs verified: $out"

# Only discard this invocation's reconstruction scratch after verification.
if $images && ! $keep_intermediates; then
  for arch in arm64 amd64; do
    stage="$run/repack-$arch"
    test ! -L "$stage" && test -d "$stage" || exit 1
    sudo rm -rf --one-file-system -- "$stage"
    rm -f -- "$run/disk-$arch.raw"
  done
fi

install_flag=()
if $deploy; then
  install_flag=(--deployed)
  source scripts/deploy.sh
  lock_deployment
  deploy_candidate "$out/fidont-pi-arm64" "$out/fidont-provision-store-linux-arm64"
fi

# Only successful VM builds participate in disk retention.
# Keep the build lock through cleanup. A housekeeping failure must not
# cause a caller to repeat an already successful deployment.
if $images && ! $keep_intermediates; then
  python3 -IB ../vm-builder/retain_builds.py "$run" "${install_flag[@]}" ||
    echo "WARNING: VM retention incomplete. Inspect $root/runs before the next image build." >&2
elif $deploy; then
  python3 -IB ../vm-builder/retain_builds.py "$run" --deployed --install-only ||
    echo "WARNING: failed to record deployment identity" >&2
fi

echo "Build complete: $out"
