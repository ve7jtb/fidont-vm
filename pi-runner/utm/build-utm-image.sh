#!/usr/bin/env bash
# Builds a stripped-down, fast-booting aarch64 UEFI Linux qcow2 image for UTM
# running FIDOn't (OpenSK CTAP 2.3) + Web UI (:8080) + VirtualHere (:7575) + USB/IP (:3240).
#
# Designed to run on an aarch64 Debian/Raspberry Pi OS host (e.g. touchly2).

set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"

WORK_DIR="${WORK_DIR:-/tmp/fidont-utm-build}"
OUT_QCOW2="${1:-/tmp/fidont-utm-arm64.qcow2}"
FIDONT_BIN="${FIDONT_BIN:-/usr/local/bin/fidont-pi}"
GADGET_SH="${GADGET_SH:-/usr/local/bin/fidont-usb-gadget.sh}"
VH_BIN="${VH_BIN:-/usr/local/sbin/vhusbdarm64}"
STORE_BIN="${STORE_BIN:-/var/lib/fidont/store.bin}"

if [[ $(id -u) -ne 0 ]]; then
  echo "Please run as root (sudo $0)" >&2
  exit 1
fi

echo "==> Installing host image-build dependencies if missing..."
NEED_PKGS=()
for pkg_cmd in "mmdebstrap:mmdebstrap" "qemu-utils:qemu-img" "dosfstools:mkfs.vfat" "mtools:mcopy" "grub-efi-arm64-bin:grub-mkstandalone" "fdisk:sfdisk" "e2fsprogs:mke2fs"; do
  pkg="${pkg_cmd%%:*}"
  cmd="${pkg_cmd##*:}"
  if ! command -v "$cmd" >/dev/null 2>&1 && ! dpkg -s "$pkg" >/dev/null 2>&1; then
    NEED_PKGS+=("$pkg")
  fi
done
if [[ ${#NEED_PKGS[@]} -gt 0 ]]; then
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${NEED_PKGS[@]}"
fi

rm -rf "$WORK_DIR"
mkdir -p "$WORK_DIR/rootfs"

echo "==> Bootstrapping minimal Debian Trixie arm64 rootfs via mmdebstrap..."
mmdebstrap \
  --variant=minbase \
  --architectures=arm64 \
  --include="systemd,systemd-sysv,udev,dbus,kmod,iproute2,procps,bash,usbip,avahi-daemon,libnss-mdns,qemu-guest-agent,linux-image-arm64,initramfs-tools" \
  --dpkgopt='path-exclude=/usr/share/doc/*' \
  --dpkgopt='path-exclude=/usr/share/man/*' \
  --dpkgopt='path-exclude=/usr/share/info/*' \
  --dpkgopt='path-exclude=/usr/share/locale/*' \
  --dpkgopt='path-include=/usr/share/locale/locale.alias' \
  trixie "$WORK_DIR/rootfs" http://deb.debian.org/debian

ROOTFS="$WORK_DIR/rootfs"

echo "==> Pruning unneeded kernel modules & firmware for minimal image size..."
KVER="$(ls -1 "$ROOTFS/lib/modules" | head -n 1)"
echo "    Kernel version: ${KVER}"

# Verify required USB gadget / VirtualHere / USB-IP / VirtIO modules exist before pruning
chroot "$ROOTFS" modinfo -k "$KVER" libcomposite usb_f_hid usb_f_fs usbip-core usbip-vudc vhci-hcd >/dev/null
if chroot "$ROOTFS" modinfo -k "$KVER" dummy_hcd >/dev/null 2>&1; then
  echo "    Found dummy_hcd + usbip-vudc + vhci-hcd!"
else
  echo "    Found usbip-vudc + vhci-hcd!"
fi

MOD_BASE="$ROOTFS/lib/modules/$KVER/kernel"
rm -rf \
  "$MOD_BASE/sound" \
  "$MOD_BASE/drivers/gpu/drm/amd" \
  "$MOD_BASE/drivers/gpu/drm/nouveau" \
  "$MOD_BASE/drivers/gpu/drm/radeon" \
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
  "$MOD_BASE/drivers/net/ethernet" \
  "$MOD_BASE/drivers/net/wan" \
  "$MOD_BASE/drivers/net/can" \
  "$MOD_BASE/drivers/bluetooth" \
  "$MOD_BASE/drivers/infiniband" \
  "$MOD_BASE/drivers/isdn" \
  "$MOD_BASE/drivers/staging" \
  "$MOD_BASE/drivers/iio" \
  "$MOD_BASE/drivers/FireWire" \
  "$MOD_BASE/drivers/thunderbolt" \
  "$MOD_BASE/drivers/accessibility" \
  "$MOD_BASE/drivers/comedi" \
  "$MOD_BASE/drivers/fpga" \
  "$MOD_BASE/drivers/gnss" \
  "$MOD_BASE/drivers/greybus" \
  "$MOD_BASE/drivers/hwmon" \
  "$MOD_BASE/drivers/input/touchscreen" \
  "$MOD_BASE/drivers/input/joystick" \
  "$MOD_BASE/drivers/input/tablet" \
  "$MOD_BASE/drivers/leds" \
  "$MOD_BASE/drivers/memstick" \
  "$MOD_BASE/drivers/mtd" \
  "$MOD_BASE/drivers/nfc" \
  "$MOD_BASE/drivers/parport" \
  "$MOD_BASE/drivers/pcmcia" \
  "$MOD_BASE/drivers/platform" \
  "$MOD_BASE/drivers/power" \
  "$MOD_BASE/drivers/slimbus" \
  "$MOD_BASE/drivers/soundwire" \
  "$MOD_BASE/drivers/spmi" \
  "$MOD_BASE/drivers/target" \
  "$MOD_BASE/drivers/tty/serial/8250" \
  "$MOD_BASE/fs/btrfs" \
  "$MOD_BASE/fs/ceph" \
  "$MOD_BASE/fs/coda" \
  "$MOD_BASE/fs/dlm" \
  "$MOD_BASE/fs/erofs" \
  "$MOD_BASE/fs/exfat" \
  "$MOD_BASE/fs/f2fs" \
  "$MOD_BASE/fs/gfs2" \
  "$MOD_BASE/fs/jfs" \
  "$MOD_BASE/fs/netfs" \
  "$MOD_BASE/fs/nfs" \
  "$MOD_BASE/fs/nfsd" \
  "$MOD_BASE/fs/nilfs2" \
  "$MOD_BASE/fs/ntfs3" \
  "$MOD_BASE/fs/ocfs2" \
  "$MOD_BASE/fs/orangefs" \
  "$MOD_BASE/fs/smb" \
  "$MOD_BASE/fs/ubifs" \
  "$MOD_BASE/fs/xfs" \
  "$ROOTFS/lib/firmware"/* 2>/dev/null || true

# Configure lean initramfs with VirtIO + ext4 drivers for instant UEFI boot in UTM
cat > "$ROOTFS/etc/initramfs-tools/conf.d/utm-slim.conf" <<'EOF'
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
virtio_console
virtio_rng
virtio_gpu
ext4
mbcache
jbd2
crc32c_generic
EOF

chroot "$ROOTFS" depmod -a "$KVER"
chroot "$ROOTFS" update-initramfs -u -k "$KVER"

# Create stable /boot/vmlinuz and /boot/initrd.img symlinks/files for GRUB
cp -f "$ROOTFS/boot/vmlinuz-$KVER" "$ROOTFS/boot/vmlinuz"
cp -f "$ROOTFS/boot/initrd.img-$KVER" "$ROOTFS/boot/initrd.img"
rm -f "$ROOTFS/boot/vmlinuz-$KVER" "$ROOTFS/boot/initrd.img-$KVER" "$ROOTFS/boot/System.map-$KVER"

echo "==> Installing FIDOn't, VirtualHere, USB/IP scripts, and provisioned store..."
install -d -m 0755 "$ROOTFS/usr/local/bin" "$ROOTFS/usr/local/sbin" "$ROOTFS/usr/local/etc/virtualhere" "$ROOTFS/var/lib/fidont"
install -m 0755 "$FIDONT_BIN" "$ROOTFS/usr/local/bin/fidont-pi"
strip --strip-unneeded "$ROOTFS/usr/local/bin/fidont-pi" 2>/dev/null || true
install -m 0755 "$GADGET_SH" "$ROOTFS/usr/local/bin/fidont-usb-gadget.sh"
if [[ -x "$VH_BIN" ]]; then
  install -m 0755 "$VH_BIN" "$ROOTFS/usr/local/sbin/vhusbdarm64"
fi
if [[ -f "$STORE_BIN" ]]; then
  install -m 0644 "$STORE_BIN" "$ROOTFS/var/lib/fidont/store.bin"
fi

cat > "$ROOTFS/usr/local/etc/virtualhere/config.ini" <<'EOF'
ServerName=FIDOnt UTM
AllowedDevices=18d1
UseAVAHI=1
EOF

cat > "$ROOTFS/etc/default/fidont-pi" <<'EOF'
# FIDOn't UTM Appliance Configuration
# Modes: virtualhere | usbip
# Profiles: composite (CTAPHID + CCID) | ccid | hid
FIDONT_USB_MODE=virtualhere
FIDONT_USB_PROFILE=composite
FIDONT_CCID_FFS_DIR=/dev/ffs-ccid
FIDONT_CCID_SECURITY=optional
FIDONT_UP_MODE=interactive
FIDONT_HTTP_ADDR=0.0.0.0:8080
FIDONT_GPIO_PIN=none
FIDONT_LED_PIN=none
FIDONT_USB_VID=0x18d1
FIDONT_USB_PID=0x0239
FIDONT_USB_SERIAL="FIDONT-UTM-0001"
FIDONT_USB_PRODUCT="Wasefire FIDOnt (UTM)"
FIDONT_EXTRA_ARGS=""
EOF

echo "==> Configuring hostname, networking, root password, and systemd services..."
echo "fidont-utm" > "$ROOTFS/etc/hostname"
cat > "$ROOTFS/etc/hosts" <<'EOF'
127.0.0.1 localhost
127.0.1.1 fidont-utm.local fidont-utm
::1       localhost ip6-localhost ip6-loopback
EOF

cat > "$ROOTFS/etc/fstab" <<'EOF'
LABEL=fidont-root /               ext4    errors=remount-ro,noatime 0 1
none              /sys/kernel/config configfs defaults,nofail       0 0
EOF

mkdir -p "$ROOTFS/etc/systemd/network"
cat > "$ROOTFS/etc/systemd/network/20-wired.network" <<'EOF'
[Match]
Name=en* eth*

[Network]
DHCP=yes
MulticastDNS=yes
EOF

# Set root password to 'fidont'
echo "root:fidont" | chroot "$ROOTFS" chpasswd

# Cap journald RAM usage so the stripped VM stays ultra-light
mkdir -p "$ROOTFS/etc/systemd/journald.conf.d"
cat > "$ROOTFS/etc/systemd/journald.conf.d/volatile.conf" <<'EOF'
[Journal]
Storage=volatile
RuntimeMaxUse=16M
EOF

cat > "$ROOTFS/etc/systemd/system/virtualhere.service" <<'EOF'
[Unit]
Description=VirtualHere USB Server (FIDOnt UTM)
Wants=network-online.target
After=network-online.target

[Service]
Type=forking
ExecStart=/usr/local/sbin/vhusbdarm64 -b -c /usr/local/etc/virtualhere/config.ini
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
  FIDOn't (OpenSK CTAP 2.3) Virtual Authenticator Appliance
======================================================================
  Guest IPv4:        \4
  Web UI & Console:  http://127.0.0.1:18080/   (or http://\4:8080/)
  VirtualHere Hub:   127.0.0.1:7575            (or \4:7575)
  Direct USB/IP:     127.0.0.1:3240            (or \4:3240)
  Console Login:     root  (password: fidont)
======================================================================

EOF

chroot "$ROOTFS" systemctl enable systemd-networkd avahi-daemon virtualhere.service fidont-usb-gadget.service fidont-pi.service

# Clean apt caches & machine-id
rm -rf "$ROOTFS/var/lib/apt/lists"/* "$ROOTFS/var/cache/apt"/* "$ROOTFS/var/log"/* "$ROOTFS/tmp"/*
: > "$ROOTFS/etc/machine-id"

echo "==> Building standalone UEFI GRUB bootloader (BOOTAA64.EFI)..."
mkdir -p "$WORK_DIR/esp_tree/EFI/BOOT"
cat > "$WORK_DIR/grub-embed.cfg" <<'EOF'
insmod part_gpt
insmod ext2
search --no-floppy --label --set=root fidont-root
linux /boot/vmlinuz root=LABEL=fidont-root rw net.ifnames=0 console=ttyAMA0,115200 console=tty0
initrd /boot/initrd.img
boot
EOF

grub-mkstandalone \
  -O arm64-efi \
  -o "$WORK_DIR/esp_tree/EFI/BOOT/BOOTAA64.EFI" \
  "boot/grub/grub.cfg=$WORK_DIR/grub-embed.cfg"

echo "==> Creating FAT32 ESP (64 MiB) and ext4 rootfs (960 MiB)..."
ESP_IMG="$WORK_DIR/esp.img"
ROOT_IMG="$WORK_DIR/root.img"
RAW_IMG="$WORK_DIR/disk.raw"

truncate -s 64M "$ESP_IMG"
mkfs.vfat -F 32 -s 1 -n EFI "$ESP_IMG" >/dev/null
mcopy -s -i "$ESP_IMG" "$WORK_DIR/esp_tree/"* ::/

echo "    Rootfs directory size: $(du -sh "$ROOTFS" | awk '{print $1}')"
truncate -s 960M "$ROOT_IMG"
mke2fs -q -t ext4 -L fidont-root -d "$ROOTFS" "$ROOT_IMG"

# Assemble 1040 MiB GPT disk:
#   1 MiB..65 MiB    (131072 sectors @ 2048):   EFI System Partition (64 MiB, >65525 clusters = strict UEFI FAT32)
#   65 MiB..1025 MiB (1966080 sectors @ 133120): Linux root
truncate -s 1040M "$RAW_IMG"
sfdisk --quiet "$RAW_IMG" <<'EOF'
label: gpt
unit: sectors
first-lba: 2048

start=2048, size=131072, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name="EFI"
start=133120, size=1966080, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="rootfs"
EOF

dd if="$ESP_IMG" of="$RAW_IMG" bs=1M seek=1 conv=notrunc status=none
dd if="$ROOT_IMG" of="$RAW_IMG" bs=1M seek=65 conv=notrunc status=none

echo "==> Compressing disk image to qcow2: ${OUT_QCOW2}"
qemu-img convert -c -f raw -O qcow2 "$RAW_IMG" "$OUT_QCOW2"
chmod 0644 "$OUT_QCOW2"
ls -lh "$OUT_QCOW2"
rm -rf "$WORK_DIR"
echo "==> Done! Image ready at ${OUT_QCOW2}"
