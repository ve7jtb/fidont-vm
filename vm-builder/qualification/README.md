# Offline guest qualification

Use a fresh disposable overlay of the matching FIDOnt VM on each architecture. The private test disk includes the candidate daemon, native Rust runner, local ECMAScript reference bundle, Node and a validated release seed. Keep it separate from the public release. Never use a live authenticator store or a guest with attached physical USB devices.

## Build on Linux

Build fidont-test and fidont-pi from pi-runner for the guest architecture with the same locked release inputs. Build the reference bundle following headless/README.md in the conformance checkout. Supply the appropriate Linux Node binary (tested with 24.22.0). Use the host architecture for the seed validator. Run from the fidont-vm root with a new disk filename and e2fsprogs installed.

```sh
umask 077
bash vm-builder/qualification/payload.sh "$arch" "$guest_test" "$guest_node" "$bundle_dir" \
    "$arch.ext4" "$factory_seed" "$host_provision_store" "$guest_daemon"
qemu-img create -f qcow2 -F qcow2 -b "$absolute_base_image" "$arch-test.qcow2"
```

Use arm64 or amd64 for arch. Boot the overlay with fresh firmware variables, no network, the guest agent and these QEMU options

```sh
-nic none -drive if=none,id=tests,file="$arch.ext4",format=raw,readonly=on \
    -device virtio-blk-pci,drive=tests,serial=FIDONT-TEST
```

## Run as root inside the disposable guest

```sh
set -e
mkdir -p /mnt/test
mount -o ro LABEL=FIDONT-TEST /mnt/test
cd /mnt/test
sha256sum -c --status SHA256SUMS
bash guest.sh regression
cat /run/fidont-qualification/status
```

The wrapper stops normal services and leaves them stopped. Copy rust.json and reference.json from /run/fidont-qualification to a fresh host directory before shutdown. Require a successful script exit and passed status. Then power off and discard the overlay. On the host run

```sh
python3 vm-builder/qualification/compare.py "$report_directory" "$arch"
python3 -B -m unittest discover -s vm-builder/qualification
```

Use integrity in guest.sh and --mode integrity for the comparator to restrict USB traffic to read-only checks. The dashboard reads /api/qualification while the candidate daemon runs. Reports and status are volatile.

## Coverage

The inventory in pi-runner/src/bin/qualification/cases.txt defines the order and expected outcomes. Both runners send CTAP commands through Linux dummy_hcd using hidraw for HID and usbfs for CCID. There is no PC/SC middleware or physical USB link in this test. The dashboard check uses HTTP only for status.

Each runner starts with its own temporary store and SCP keys. The fixture checks the original guest store, keys and configuration by digest on exit. Integrity checks the factory GetInfo profile on both transports. The native expectations are pinned to this profile and must be reviewed when the factory metadata changes. Regression creates temporary non-discoverable credentials and verifies assertions on the opposite transport, including rejection of a corrupted signature for ES256 and both FN-DSA variants. Cleanup discards the temporary state. PIN changes, reset and discoverable credential management are outside this matrix.
