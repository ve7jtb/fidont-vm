# Offline guest qualification

Use a fresh disposable overlay of the matching FIDOnt VM on each architecture. The private test disk includes the candidate daemon, native Rust runner, local ECMAScript reference bundle, Node and a validated release seed. Keep it separate from the public release. Never use a live authenticator store or a guest with attached physical USB devices.

## Automated dual-architecture qualification on Touchly2

Use a new private working directory with a short path for QEMU sockets. Provide
the extracted QEMU, SeaBIOS, AAVMF and OVMF trees under tools/usr, and the
pinned node-v24.22.0-linux-{arm64,x64} directories. The host needs KVM for
ARM64, qemu-img, debugfs, e2fsprogs and Python 3.11+. Set Q to the absolute
vm-builder/qualification directory, RUN to the completed build directory
and INPUT to the matching reference bundle directory.

```sh
bash "$Q/qualify.sh" "$RUN" "$INPUT" --profile development
python3 -B "$Q/gate.py" "$PWD" --profile development
```

The host bootstraps both offline guests, saves public registration records,
requests an OS reboot and requires different Linux boot IDs. The second boot
checks discovery, GetNextAssertion and signatures for both RPs over HID and
CCID. Only the disposable overlay contains the temporary credential store.
The guest discards it before normal regression tests. Keep the two evidence
directories, per-guest manifests, .first, .second, .session and both provenance
files with summary.json. The manual single-boot run below does not satisfy the
dual-guest gate. Keep failed overlays private and discard them after diagnosis.

For release qualification use --profile release --vm "$VM_COMMIT" --reference
"$REFERENCE_COMMIT" with both full revisions from clean builds. Pass
--qualification "$EVIDENCE" --reference-commit "$REFERENCE_COMMIT" to
package-all.py to require host replay against the distribution manifest.
Development qualification permits uncommitted changes and cannot satisfy
that release check when either build has a dirty working tree.

## Build on Linux

The Touchly2 builder puts fidont-test in the run's qualification directory alongside the separate release output. Use fidont-test and fidont-pi for the same guest architecture from the same locked build. Build the reference bundle following headless/README.md in the conformance checkout. Supply the appropriate Linux Node binary (tested with 24.22.0). Use the host architecture for the seed validator. Run from the fidont-vm root with a new disk filename and e2fsprogs installed.

```sh
umask 077
bash vm-builder/qualification/payload.sh "$arch" "$guest_test" "$guest_node" "$bundle_dir" \
    "$arch.ext4" "$factory_seed" "$host_provision_store" "$guest_daemon"
qemu-img create -f qcow2 -F qcow2 -b "$absolute_base_image" "$arch-test.qcow2"
```

The packager checks the architecture of all three ELF programs. It checks reference.lock.json against the bundled code and the normalized suite content. That content hash excludes only the checkout commit, which the manifest records separately. Review source changes before updating the pins. Use the esbuild version from the conformance repository and a clean build directory.

Use arm64 or amd64 for arch. Boot the overlay with fresh firmware variables, no network, the guest agent and these QEMU options

```sh
-nic none -drive if=none,id=tests,file="$arch.ext4",format=raw,readonly=on \
    -device virtio-blk-pci,drive=tests,serial=FIDONT-TEST
```

Retain reference-build.json directly from the conformance checkout build and BUILD_PROVENANCE.json from the image output directory alongside the host manifest. Retain the generated $arch.ext4.json build manifest on the host. Generate an independent UUID with uuidgen, convert it to lowercase and pass it to the guest as $session. Never reuse this ID. The manifest records the source revisions and hashes of the actual artifacts. It must come from a trusted build. The files on the guest alone do not prove provenance.

## Run as root inside the disposable guest

```sh
set -e
mkdir -p /mnt/test
mount -o ro LABEL=FIDONT-TEST /mnt/test
cd /mnt/test
sha256sum -c --status SHA256SUMS
bash guest.sh regression "$session"
cat /run/fidont-qualification/status
```

The wrapper verifies the installed service, dashboard, full credential access and empty factory inventory before testing. It checks the native identity and pinned Node binary against the host manifest. The wrapper stops normal services and leaves them stopped. Copy all reports including status, session, report.html, usb.log, cleanup.log, pcsc.log if present and every JSON file from /run/fidont-qualification to a fresh host directory before shutdown. Require a successful script exit and passed status. Then power off and discard the overlay. On the host run

```sh
python3 vm-builder/qualification/compare.py "$report_directory" "$arch" "$arch.ext4.json" "$session"
python3 -B vm-builder/qualification/replay.py "$report_directory" "$arch" "$arch.ext4.json" "$session"
python3 -B -m unittest discover -s vm-builder/qualification
```

The replay command verifies the dashboard download and injects 24 defects into temporary copies of a complete regression run. Use integrity in guest.sh and --mode integrity for the comparator to restrict USB traffic to read-only checks. Skip replay in that mode. The dashboard reads /api/qualification while the candidate daemon runs. Open the exported report.html offline for the completed result and downloadable JSON. Require the host comparator to pass before accepting any run. Startup, power loss or cleanup failure can leave no receipt. Discard that overlay and repeat with a fresh session.

## Coverage

The inventory in pi-runner/src/bin/qualification/cases.txt defines the order and expected outcomes. Both runners send CTAP commands through Linux dummy_hcd using hidraw for HID and usbfs for CCID. The direct path needs no PC/SC middleware. In a guest with pcscd and fidont-ccid-client installed, the fixture also checks GetInfo through PC/SC after the direct exchanges. Keep the PC/SC service from claiming the interface during the direct phase. The optional check is reported separately. No physical USB device is needed. Loopback HTTP supplies the dashboard state, dynamic metadata and the UI-only disable and enable operations. All CTAP commands use simulated USB.

Each runner starts with its own temporary store and SCP keys. The fixture checks the original guest store, keys and configuration by digest on exit. Integrity checks the factory GetInfo profile on both transports. The native expectations are pinned to this profile and must be reviewed when the factory metadata changes. Regression creates temporary non-discoverable credentials and verifies assertions on the opposite transport, including rejection of a corrupted signature for ES256 and both FN-DSA variants. Cleanup discards the temporary state. Each runner also creates a discoverable ES256 credential. A shared Node fixture drives restarts, PIN changes, authenticated enumeration, user update, deletion and reset over the USB adapter. Each runner verifies discovery and allow-list responses across both transports and restarts. The reference then runs seven original Mocha tests over HID. They cover GetInfo P-1 through P-3, key agreement P-1 for each PIN protocol, MakeCredential request P-1 and GetAssertion request P-1. A registered case only counts if Mocha reports it as passed. Each lifecycle checks live metadata against both transports at eleven checkpoints, including a persisted algorithm change. Deletion is verified before reset. The multi-account matrix exercises ES256 and both FN-DSA variants, stale updates, conflicts, disabled records, access changes and CCID policy. Each restart preserves the temporary store until its runner finishes. An interrupted fixture requires a new overlay.
