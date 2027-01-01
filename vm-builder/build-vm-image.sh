#!/usr/bin/env bash
# Universal Multi-Hypervisor VM Image Builder for FIDOn't (OpenSK CTAP 2.3)
#
# Builds stripped-down UEFI Linux virtual appliance disk images (arm64 & amd64)
# with kernel drivers and guest agents for:
#   - VMware Fusion & VMware Workstation (NVMe, PVSCSI, VMXNET3, E1000E, open-vm-tools)
#   - UTM & QEMU / KVM / libvirt (VirtIO block/scsi/net/gpu/rng, qemu-guest-agent)
#   - Oracle VirtualBox & Proxmox (AHCI/SATA, VirtIO, E1000, UEFI)
#   - Microsoft Hyper-V (VMBus storvsc/netvsc)
#
# Outputs per architecture:
#   - fidont-ctap23-<arch>.qcow2        (compressed QCOW2 for UTM / QEMU / KVM)
#   - fidont-ctap23-<arch>.vmdk         (monolithicSparse VMDK for .vmwarevm / vmrun)
#   - fidont-ctap23-<arch>-stream.vmdk  (streamOptimized VMDK for .ova / OVF 1.0)
#
# Usage:
#   sudo ./build-vm-image.sh --arch arm64 --out-dir $HOME/fidont-builds/dist \
#     --fidont-bin $HOME/fidont-builds/dist/fidont-pi-arm64 --vh-bin /usr/local/sbin/vhusbdarm64 \
#     --gadget-sh /usr/local/bin/fidont-usb-gadget.sh --store-bin "$HOME/fidont-builds/inputs/release-store.bin"

set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"

ARCH="arm64"
BUILD_HOME=$(getent passwd "${SUDO_USER:-$(id -un)}" | cut -d: -f6)
: "${BUILD_HOME:?Unable to resolve build user home}"
BUILD_ROOT="$BUILD_HOME/fidont-builds"
OUT_DIR="$BUILD_ROOT/dist"
FIDONT_BIN=""
VH_BIN=""
GADGET_SH="/usr/local/bin/fidont-usb-gadget.sh"
STORE_BIN=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch)       ARCH="$2"; shift 2 ;;
    --out-dir)    OUT_DIR="$2"; shift 2 ;;
    --fidont-bin) FIDONT_BIN="$2"; shift 2 ;;
    --vh-bin)     VH_BIN="$2"; shift 2 ;;
    --gadget-sh)  GADGET_SH="$2"; shift 2 ;;
    --store-bin)  STORE_BIN="$2"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [[ $(id -u) -ne 0 ]]; then
  echo "Error: must run as root (sudo $0 ...)" >&2
  exit 1
fi

case "$ARCH" in
  arm64)
    KERNEL_PKG="linux-image-arm64"
    SD_BOOT_EFI="/usr/lib/systemd/boot/efi/systemd-bootaa64.efi"
    EFI_BOOT_NAME="BOOTAA64.EFI"
    SERIAL_CONSOLE="console=ttyAMA0,115200"
    [[ -z "$FIDONT_BIN" ]] && FIDONT_BIN="$OUT_DIR/fidont-pi-arm64"
    [[ -z "$VH_BIN" ]] && VH_BIN="/usr/local/sbin/vhusbdarm64"
    VH_ARCH_LINK="vhusbdarm64"
    ;;
  amd64)
    KERNEL_PKG="linux-image-amd64"
    SD_BOOT_EFI="/usr/lib/systemd/boot/efi/systemd-bootx64.efi"
    EFI_BOOT_NAME="BOOTX64.EFI"
    SERIAL_CONSOLE="console=ttyS0,115200"
    [[ -z "$FIDONT_BIN" ]] && FIDONT_BIN="$OUT_DIR/fidont-pi-amd64"
    [[ -z "$VH_BIN" ]] && VH_BIN="$BUILD_ROOT/inputs/vhusbdx86_64"
    VH_ARCH_LINK="vhusbdx86_64"
    ;;
  *)
    echo "Unsupported --arch '$ARCH' (expected 'arm64' or 'amd64')" >&2
    exit 2
    ;;
esac

if [[ -z "$STORE_BIN" || ! -f "$STORE_BIN" || -L "$STORE_BIN" || "$STORE_BIN" -ef /var/lib/fidont/store.bin ]]; then
  echo "Provide --store-bin with a dedicated, provisioned VM release store" >&2
  exit 1
fi
HOST_HELPER="${FIDONT_HOST_HELPER:-$OUT_DIR/fidont-provision-store-linux-$(dpkg --print-architecture)}"
"$HOST_HELPER" --validate-release-store "$STORE_BIN"

PROVISION_BIN="$OUT_DIR/fidont-provision-store-linux-${ARCH}"
for f in "$PROVISION_BIN" "$FIDONT_BIN" "$GADGET_SH" "$VH_BIN"; do
  if [[ ! -f "$f" ]]; then
    echo "Error: required input file missing: $f" >&2
    exit 1
  fi
done

mkdir -p /var/tmp
WORK_DIR=$(mktemp -d "/var/tmp/fidont-vm-build-${ARCH}.XXXXXXXX")
ROOTFS="${WORK_DIR}/rootfs"
mkdir -p "$ROOTFS" "$OUT_DIR"

echo "==> [${ARCH}] Bootstrapping Debian Trixie (+ trixie-updates & trixie-security) minbase rootfs via mmdebstrap..."
mmdebstrap \
  --variant=minbase \
  --architectures="$ARCH" \
  --aptopt='Apt::Install-Recommends "false"' \
  --include="systemd,systemd-sysv,udev,dbus,kmod,iproute2,procps,bash,usbip,avahi-daemon,libnss-mdns,qemu-guest-agent,open-vm-tools,initramfs-tools,${KERNEL_PKG},systemd-boot-efi" \
  --dpkgopt='path-exclude=/usr/share/doc/*' \
  --dpkgopt='path-exclude=/usr/share/man/*' \
  --dpkgopt='path-exclude=/usr/share/info/*' \
  --dpkgopt='path-exclude=/usr/share/locale/*' \
  --dpkgopt='path-include=/usr/share/locale/locale.alias' \
  trixie "$ROOTFS" \
  "deb http://deb.debian.org/debian trixie main" \
  "deb http://deb.debian.org/debian trixie-updates main" \
  "deb http://security.debian.org/debian-security trixie-security main"

KVER="$(ls -1 "$ROOTFS/lib/modules")"
bash "$(dirname "$0")/check-trixie.sh" "$ROOTFS" "$ARCH" "$KVER"
echo "==> [${ARCH}] Kernel version: ${KVER}"

# Verify essential USB gadget/IP + multi-VM storage/network modules exist
chroot "$ROOTFS" modinfo -k "$KVER" libcomposite usb_f_hid usb_f_fs usbip-core usbip-vudc vhci-hcd virtio_blk virtio_net nvme vmxnet3 >/dev/null
echo "    Verified USB/IP, FunctionFS (CCID), VirtIO, NVMe, and VMXNET3 kernel modules."

echo "==> [${ARCH}] Pruning non-VM hardware drivers & firmware while keeping UTM/VMware/VBox/KVM/Hyper-V drivers..."
MOD_BASE="$ROOTFS/lib/modules/$KVER/kernel"
rm -rf \
  "$MOD_BASE/sound" \
  "$MOD_BASE/drivers/gpu/drm/amd" \
  "$MOD_BASE/drivers/gpu/drm/nouveau" \
  "$MOD_BASE/drivers/gpu/drm/radeon" \
  "$MOD_BASE/drivers/gpu/drm/i915" \
  "$MOD_BASE/drivers/gpu/drm/xe" \
  "$MOD_BASE/drivers/gpu/drm/msm" \
  "$MOD_BASE/drivers/gpu/drm/panfrost" \
  "$MOD_BASE/drivers/gpu/drm/panthor" \
  "$MOD_BASE/drivers/gpu/drm/tegra" \
  "$MOD_BASE/drivers/gpu/drm/imagination" \
  "$MOD_BASE/drivers/gpu/drm/lima" \
  "$MOD_BASE/drivers/gpu/drm/v3d" \
  "$MOD_BASE/drivers/gpu/drm/vc4" \
  "$MOD_BASE/drivers/gpu/drm/etnaviv" \
  "$MOD_BASE/drivers/media" \
  "$MOD_BASE/drivers/net/wireless" \
  "$MOD_BASE/drivers/net/wan" \
  "$MOD_BASE/drivers/net/can" \
  "$MOD_BASE/drivers/bluetooth" \
  "$MOD_BASE/drivers/infiniband" \
  "$MOD_BASE/drivers/isdn" \
  "$MOD_BASE/drivers/staging" \
  "$MOD_BASE/drivers/iio" \
  "$MOD_BASE/drivers/FireWire" \
  "$MOD_BASE/drivers/thunderbolt" \
  "$MOD_BASE/drivers/fpga" \
  "$MOD_BASE/drivers/gnss" \
  "$MOD_BASE/drivers/mtd" \
  "$MOD_BASE/drivers/nfc" \
  "$MOD_BASE/fs/btrfs" \
  "$MOD_BASE/fs/ceph" \
  "$MOD_BASE/fs/f2fs" \
  "$MOD_BASE/fs/gfs2" \
  "$MOD_BASE/fs/jfs" \
  "$MOD_BASE/fs/nfs" \
  "$MOD_BASE/fs/nfsd" \
  "$MOD_BASE/fs/ocfs2" \
  "$MOD_BASE/fs/smb" \
  "$MOD_BASE/fs/xfs" \
  "$ROOTFS/lib/firmware"/* 2>/dev/null || true

# Prune heavy physical 10G/100G NIC vendors while keeping intel (e1000/e1000e), amd (pcnet32), realtek
if [[ -d "$MOD_BASE/drivers/net/ethernet" ]]; then
  for d in "$MOD_BASE/drivers/net/ethernet"/*; do
    [[ -d "$d" ]] || continue
    bname="$(basename "$d")"
    case "$bname" in
      intel|amd|realtek) ;;
      *) rm -rf "$d" ;;
    esac
  done
fi

# Configure multi-hypervisor initramfs
cat > "$ROOTFS/etc/initramfs-tools/conf.d/multi-vm.conf" <<'EOF'
MODULES=list
COMPRESS=zstd
EOF

cat > "$ROOTFS/etc/initramfs-tools/modules" <<'EOF'
virtio
virtio_ring
virtio_pci
virtio_mmio
virtio_blk
virtio_scsi
virtio_net
net_failover
failover
virtio_console
virtio_rng
virtio_gpu
nvme_core
nvme
scsi_mod
sd_mod
sr_mod
ahci
libahci
libata
vmw_pvscsi
mptspi
mptscsih
mptbase
vmxnet3
e1000
e1000e
pcnet32
vmw_vmci
vmw_vsock_vmci_transport
hv_vmbus
hv_storvsc
hv_netvsc
xhci_hcd
xhci_pci
ehci_hcd
ehci_pci
usbhid
hid_generic
hid
ext4
mbcache
jbd2
crc32c_generic
EOF

chroot "$ROOTFS" depmod -a "$KVER"
chroot "$ROOTFS" update-initramfs -u -k "$KVER"

echo "==> [${ARCH}] Staging UEFI systemd-boot (${EFI_BOOT_NAME}), kernel, and initramfs on ESP..."
if [[ ! -f "$ROOTFS${SD_BOOT_EFI}" ]]; then
  echo "Error: systemd-boot binary missing at ${ROOTFS}${SD_BOOT_EFI}" >&2
  exit 1
fi
mkdir -p "$WORK_DIR/esp_tree/EFI/BOOT" "$WORK_DIR/esp_tree/EFI/systemd" "$WORK_DIR/esp_tree/loader/entries" "$ROOTFS/boot/efi"
cp -f "$ROOTFS${SD_BOOT_EFI}" "$WORK_DIR/esp_tree/EFI/BOOT/${EFI_BOOT_NAME}"
cp -f "$ROOTFS${SD_BOOT_EFI}" "$WORK_DIR/esp_tree/EFI/systemd/$(basename "$SD_BOOT_EFI")"
cp -f "$ROOTFS/boot/vmlinuz-$KVER" "$WORK_DIR/esp_tree/vmlinuz"
cp -f "$ROOTFS/boot/initrd.img-$KVER" "$WORK_DIR/esp_tree/initrd.img"

cat > "$WORK_DIR/esp_tree/loader/loader.conf" <<'EOF'
default fidont.conf
timeout 0
console-mode keep
editor no
EOF

cat > "$WORK_DIR/esp_tree/loader/entries/fidont.conf" <<EOF
title   FIDOn't (OpenSK CTAP 2.3) Virtual Authenticator
linux   /vmlinuz
initrd  /initrd.img
options root=LABEL=fidont-root rw net.ifnames=0 ${SERIAL_CONSOLE} console=tty0
EOF

rm -f "$ROOTFS/boot/vmlinuz-$KVER" "$ROOTFS/boot/initrd.img-$KVER" "$ROOTFS/boot/System.map-$KVER" "$ROOTFS/boot/config-$KVER"

echo "==> [${ARCH}] Installing FIDOn't, VirtualHere, USB/IP scripts, and provisioned store..."
install -d -m 0755 "$ROOTFS/usr/local/bin" "$ROOTFS/usr/local/sbin" "$ROOTFS/usr/local/etc/virtualhere"
install -d -m 0700 "$ROOTFS/var/lib/fidont"
install -m 0755 "$FIDONT_BIN" "$ROOTFS/usr/local/bin/fidont-pi"
install -m 0755 "$GADGET_SH" "$ROOTFS/usr/local/bin/fidont-usb-gadget.sh"

install -m 0755 "$PROVISION_BIN" "$ROOTFS/usr/local/bin/fidont-provision-store"

if [[ -f "$VH_BIN" ]]; then
  install -m 0755 "$VH_BIN" "$ROOTFS/usr/local/sbin/vhusbd"
  ln -sf vhusbd "$ROOTFS/usr/local/sbin/${VH_ARCH_LINK}"
fi
"$HOST_HELPER" --export-release-store "$STORE_BIN" "$ROOTFS/var/lib/fidont/store.bin"
echo seeded > "$ROOTFS/var/lib/fidont/store.initialize"

cat > "$ROOTFS/usr/local/etc/virtualhere/config.ini" <<'EOF'
ServerName=FIDOnt VM
AllowedDevices=18d1
UseAVAHI=1
EOF

cat > "$ROOTFS/etc/default/fidont-pi" <<EOF
# FIDOn't Multi-Hypervisor Virtual Appliance Configuration (${ARCH})
# Modes: virtualhere | usbip
# Profiles: composite (CTAPHID + CCID) | ccid | hid
FIDONT_USB_MODE=virtualhere
FIDONT_CREDENTIAL_MANAGEMENT=full
FIDONT_USB_PROFILE=composite
FIDONT_CCID_FFS_DIR=/dev/ffs-ccid
FIDONT_CCID_SECURITY=optional
FIDONT_UP_MODE=interactive
FIDONT_HTTP_ADDR=0.0.0.0:8080
FIDONT_GPIO_PIN=none
FIDONT_LED_PIN=none
FIDONT_VH_BIN=/usr/local/sbin/vhusbd
FIDONT_USB_VID=0x18d1
FIDONT_USB_PID=0x0239
FIDONT_USB_SERIAL="FIDONT-VM-0001"
FIDONT_USB_PRODUCT="Wasefire FIDOnt (VM)"
FIDONT_EXTRA_ARGS=""
EOF

echo "fidont-vm" > "$ROOTFS/etc/hostname"
cat > "$ROOTFS/etc/hosts" <<'EOF'
127.0.0.1 localhost
127.0.1.1 fidont-vm.local fidont-vm
::1       localhost ip6-localhost ip6-loopback
EOF

cat > "$ROOTFS/etc/fstab" <<'EOF'
LABEL=fidont-root /                  ext4     errors=remount-ro,noatime 0 1
LABEL=EFI         /boot/efi          vfat     umask=0077,nofail         0 2
none              /sys/kernel/config configfs defaults,nofail           0 0
EOF

mkdir -p "$ROOTFS/etc/systemd/network"
cat > "$ROOTFS/etc/systemd/network/20-wired.network" <<'EOF'
[Match]
Name=en* eth* ens* eno*

[Network]
DHCP=yes
MulticastDNS=yes
EOF

echo "root:fidont" | chroot "$ROOTFS" chpasswd

mkdir -p "$ROOTFS/etc/systemd/journald.conf.d"
cat > "$ROOTFS/etc/systemd/journald.conf.d/volatile.conf" <<'EOF'
[Journal]
Storage=volatile
RuntimeMaxUse=16M
EOF

cat > "$ROOTFS/etc/systemd/system/virtualhere.service" <<'EOF'
[Unit]
Description=VirtualHere USB Server (FIDOnt VM)
Wants=network-online.target
After=network-online.target

[Service]
Type=forking
ExecStart=/usr/local/sbin/vhusbd -b -c /usr/local/etc/virtualhere/config.ini
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

cat > "$ROOTFS/etc/systemd/system/fidont-usb-gadget.service" <<'EOF'
[Unit]
Description=FIDOn't Virtual USB HID FIDO2 Gadget (VirtualHere & USB/IP)
After=local-fs.target virtualhere.service
Before=fidont-pi.service

[Service]
Type=oneshot
RemainAfterExit=yes
EnvironmentFile=-/etc/default/fidont-pi
ExecStart=/bin/bash -c '/usr/local/bin/fidont-usb-gadget.sh "${FIDONT_USB_MODE:-virtualhere}"'
ExecStop=/usr/local/bin/fidont-usb-gadget.sh stop

[Install]
WantedBy=multi-user.target
EOF

cat > "$ROOTFS/etc/systemd/system/fidont-pi.service" <<'EOF'
[Unit]
Description=FIDOn't (OpenSK CTAP 2.3) Standalone Authenticator & Web UI
After=network.target fidont-usb-gadget.service
Wants=fidont-usb-gadget.service

[Service]
Type=simple
EnvironmentFile=-/etc/default/fidont-pi
ExecStart=/bin/bash -c 'exec /usr/local/bin/fidont-pi --hid-device /dev/hidg0 --ccid-ffs-dir "${FIDONT_CCID_FFS_DIR:-/dev/ffs-ccid}" --ccid-security "${FIDONT_CCID_SECURITY:-optional}" --store /var/lib/fidont/store.bin --up-mode "${FIDONT_UP_MODE:-interactive}" --http-addr "${FIDONT_HTTP_ADDR:-0.0.0.0:8080}" --gpio-pin "${FIDONT_GPIO_PIN:-none}" --led-pin "${FIDONT_LED_PIN:-none}" ${FIDONT_EXTRA_ARGS:-}'
Restart=always
RestartSec=1

[Install]
WantedBy=multi-user.target
EOF

cat > "$ROOTFS/etc/issue" <<'EOF'

======================================================================
  FIDOn't (OpenSK CTAP 2.3) Virtual Authenticator Appliance (\m)
======================================================================
  Guest IPv4:        \4   (mDNS: fidont-vm.local)
  Web UI & Console:  http://\4:8080/   (UTM forward: http://127.0.0.1:18080/)
  VirtualHere Hub:   \4:7575           (UTM forward: 127.0.0.1:7575)
  Direct USB/IP:     \4:3240           (UTM forward: 127.0.0.1:3240)
  Console Login:     root  (password: fidont)
======================================================================

EOF

# networkd runs unprivileged. A private build umask must not hide public guest files.
chmod 0644 "$ROOTFS/etc/hosts" "$ROOTFS/etc/systemd/network/20-wired.network" \
  "$ROOTFS/etc/systemd/system/"{fidont-pi,fidont-usb-gadget,virtualhere}.service
chroot "$ROOTFS" systemctl enable \
  systemd-networkd \
  avahi-daemon \
  qemu-guest-agent \
  open-vm-tools \
  virtualhere.service \
  fidont-usb-gadget.service \
  fidont-pi.service 2>/dev/null || true

rm -rf "$ROOTFS/var/lib/apt/lists"/* "$ROOTFS/var/cache/apt"/* "$ROOTFS/var/log"/* "$ROOTFS/tmp"/*
: > "$ROOTFS/etc/machine-id"

echo "==> [${ARCH}] Creating 128 MiB UEFI FAT32 ESP + 1024 MiB ext4 rootfs..."
ESP_IMG="$WORK_DIR/esp.img"
ROOT_IMG="$WORK_DIR/root.img"
RAW_IMG="$WORK_DIR/disk.raw"

echo "    [${ARCH}] ESP tree size: $(du -sh "$WORK_DIR/esp_tree" | awk '{print $1}')"
truncate -s 128M "$ESP_IMG"
mkfs.vfat -F 32 -s 1 -n EFI "$ESP_IMG" >/dev/null
mcopy -s -i "$ESP_IMG" "$WORK_DIR/esp_tree/"* ::/

echo "    [${ARCH}] Rootfs directory size: $(du -sh "$ROOTFS" | awk '{print $1}')"
truncate -s 1024M "$ROOT_IMG"
mke2fs -q -t ext4 -L fidont-root -d "$ROOTFS" "$ROOT_IMG"
debugfs -R "cat /var/lib/fidont/store.bin" "$ROOT_IMG" > "$WORK_DIR/guest-store.bin"
cmp "$WORK_DIR/guest-store.bin" "$ROOTFS/var/lib/fidont/store.bin"
"$HOST_HELPER" --validate-release-store "$WORK_DIR/guest-store.bin"

# 1168 MiB GPT disk:
#   1 MiB..129 MiB    (262144 sectors @ 2048):    EFI System Partition (128 MiB FAT32)
#   129 MiB..1153 MiB (2097152 sectors @ 264192): Linux ext4 rootfs (1024 MiB)
truncate -s 1168M "$RAW_IMG"
sfdisk --quiet "$RAW_IMG" <<'EOF'
label: gpt
unit: sectors
first-lba: 2048

start=2048, size=262144, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name="EFI"
start=264192, size=2097152, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="rootfs"
EOF

dd if="$ESP_IMG" of="$RAW_IMG" bs=1M seek=1 conv=notrunc status=none
dd if="$ROOT_IMG" of="$RAW_IMG" bs=1M seek=129 conv=notrunc status=none

OUT_QCOW2="${OUT_DIR}/fidont-ctap23-${ARCH}.qcow2"
OUT_VMDK="${OUT_DIR}/fidont-ctap23-${ARCH}.vmdk"
OUT_STREAM_VMDK="${OUT_DIR}/fidont-ctap23-${ARCH}-stream.vmdk"

echo "==> [${ARCH}] Converting disk image to compressed QCOW2 & VMDK formats..."
qemu-img convert -c -f raw -O qcow2 "$RAW_IMG" "$OUT_QCOW2"
qemu-img convert -f raw -O vmdk "$RAW_IMG" "$OUT_VMDK"
qemu-img convert -f raw -O vmdk -o subformat=streamOptimized "$RAW_IMG" "$OUT_STREAM_VMDK"
chmod 0644 "$OUT_QCOW2" "$OUT_VMDK" "$OUT_STREAM_VMDK"

ls -lh "$OUT_QCOW2" "$OUT_VMDK" "$OUT_STREAM_VMDK"
rm -rf "$WORK_DIR"
echo "==> [${ARCH}] Build complete!"
