# Offline guest qualification

Use a fresh disposable overlay of the matching FIDOnt VM on each architecture. The private test disk includes the candidate daemon, native Rust runner, local ECMAScript reference bundle, Node and a validated release seed. Keep it separate from the public release. Never use a live authenticator store or a guest with attached physical USB devices.

## Conformance Tests in the VM dashboard

Public v0.2.18 release VMs run Rust integrity and regression checks with
a pinned Node runtime for orchestration. They support both configuration profiles
and both transports. The two GetInfo checks and six signature cases run with
factory settings and both transports selected. Private dashboard images add
ECMAScript, credential lifecycle checks and the full CTAP suite. Keep these
images private. Physical devices and images without a test service reject starts.

To build public images, pass `--public-tests NODE_DIR` before the source archive
to build-touchly2.sh. Supply the pinned Linux Node arm64 and x64 directories
and their original .tar.xz archives for the license. The builder checks both
runtime and license hashes. Never use a private dashboard image as a base.
 The live
authenticator's **FIDO Conformance Test Mode** preset is for external HID and
CCID tools. Leave it off for built-in tests. It auto-approves user presence
after 50 ms and permits CCID administration with optional secure messaging.
An external tool can change the live credential store and PIN.

The test console shows UTC times, runner phases, selected daemon events and
USB command names, sizes, CTAP status and elapsed time. It excludes raw
requests, responses, debug dumps and credentials. Download the latest session
as text, HTML or JSON before starting another run or rebooting. The fixture
checks the simulated FIDOnt interface by USB identity and dummy_hcd ancestry
so the UTM keyboard, mouse and tablet can remain attached.

Open the VM dashboard over HTTP on port 8080 on a trusted network. Use the
default VM settings (VirtualHere, composite USB, GPIO off). Disconnect any
active USB client before starting. In **Conformance Tests**, choose Rust,
ECMAScript or both, and HID, CCID or both. Confirm the temporary interruption
of USB sharing. Keep the page open for live results. If you reload during a
run, the maintenance page returns to the dashboard once the service is back.

The **Configuration** selector applies to all three actions.

* **Factory conformance** is the default. It uses the reviewed factory metadata
  and release seed with the configured consumer or enterprise capability,
  reset minimum PIN length and reset Always UV value. Enterprise starts disabled.
* **Current configuration** snapshots the algorithm selections, Always UV,
  minimum PIN length, enterprise enablement and attestation defaults at startup.
  The fixture uses its own keys and test issuer. A generated batch profile
  requests a new key and certificate with the selected algorithms. External
  credentials, private keys, PINs, forced PIN changes and encrypted identifiers
  are never imported. The dashboard lists omissions and the selected policy.
  A mismatch during provisioning stops the run. Tests that require a disabled
  algorithm, a shorter PIN or a different UV policy can fail.
  Each full-suite group starts with a fresh instance of that configuration.
  Cleanup is recorded before replacement. The two protocol 2 token groups
  check for an existing PIN before their own Reset and SetPIN. Each receives
  an independent random PIN over simulated HID for that precondition.
  The setup helper restores the selected profile after administrative
  resets. Raw CTAP reset tests observe the factory policy directly.
  Before the full run, the fixture checks reset, enterprise availability,
  minimum PIN increases and persistence across daemon restart. It checks
  every enabled credential algorithm on both transports with batch and
  enterprise requests, using omitted, packed, none and MTC preferences.
  Only the temporary fixture is reset.
  The optional API parameter is appended as `&profile=current` or
  `&profile=factory` after the transport selector.

* **Run Full Authenticator Suite** runs the original ECMAScript CTAP 2.3
  authenticator inventory. It overrides the runner and transport selectors. Protocol cases
  and shared setup use HID. The NFC file sends test APDUs over CCID.
  This profile registers 578 cases including 10 Bluetooth LE cases that
  skip on a USB-only guest. UpdateAndDelete F-3 and F-4 come from the
  headless supplement pinned to `credmgmt-rpid-scoping-tests` at `24bedc3`.
  They check that a token scoped to another RP cannot update or delete a
  credential. The enterprise profile follows the presence of the ep option,
  including when it starts disabled. The suite excludes server and UAF modules. The full
  button runs the original suite independently of the two-runner regression
  and the separate attestation matrix. External conformance mode can stay off.
  Each row identifies a file, ordinal and source case. A skipped row indicates
  an unmet suite precondition, unavailable BLE or manual selection. A failed
  assertion, hook error, missing result, inventory mismatch or failed restoration
  prevents a pass. Check the downloaded JSON for hook errors. Allow up to
  55 minutes plus USB restoration. These local results are not certification.
* **Run Integrity Tests** checks GetInfo against the selected profile and live
  metadata of a temporary authenticator. It does not inspect your credentials.
* **Run Regression Tests** adds ES256 and both FN-DSA signature checks.
  Selecting one bus keeps registration and assertion on that bus. Both buses
  enable both directions, resident credentials, PIN and management checks.
  ECMAScript with both buses also runs seven original CTAP cases.
  Rust performs its own test PIN, management, assertion and GetInfo checks.
  Node coordinates restarts, discovery, metadata comparisons, reset and the
  multi-account matrix.
* During the active run, use **Cancel Tests** to stop and restore USB.
  Wait for the final session verdict. Skipped cases did not complete.
* Download HTML or JSON from the results card. Only the last run is retained,
  in RAM until the next run or reboot. Pending metadata tests are shown separately.
  Dashboard results do not replace reboot testing or independent release replay.

The systemd worker pauses the normal service, prevents USB export, mounts
the original state read-only in a private mount namespace, and uses a
loopback-only network and dummy_hcd. Each runner gets its own test store.
The service's ExecStopPost restores the normal gadget and daemon, checks their
health, and compares the original files with the quiesced checksums. If a
run fails, inspect `journalctl -u fidont-dashboard-tests` inside the VM.

For a populated-store regression, boot a new disposable QEMU overlay with
a restricted virtual NIC, copy test_populated.sh and test_dashboard.cjs to
/root, then create /run/dashboard-disposable-overlay and run
`bash /root/test_populated.sh` before the smoke tests below. The setup masks
the empty guest store with RAM-backed test data until shutdown. Discard the
overlay afterward. For recovery tests, copy test_interruptions.cjs to /root
and run `./node /root/test_interruptions.cjs` from /usr/local/lib/fidont-tests
on the disposable guest. This checks a busy lock, cancellation and forced
worker termination. Never run this on a live VM or a physical authenticator.

### Build private dashboard images on Touchly2

Use a fresh private directory with the tools and Node trees described below,
a checkout of this revision with the matching metadata and pi-runner sources,
the completed build directory RUN and reference bundle INPUT. The builder
uses sudo to mount a temporary copy of the verified base disk. It writes
standalone QCOW2 files here, outside the distribution output directory.

```sh
umask 077
for arch in arm64 amd64; do
    bash "$Q/dashboard-image.sh" "$RUN" "$INPUT" "$arch"
done
```

To test a disposable copy of a private image from inside the guest, copy
`test_dashboard.cjs` into /root, then run as root after USB is ready.

```sh
cd /usr/local/lib/fidont-tests
./node /root/test_dashboard.cjs integrity both both
./node /root/test_dashboard.cjs regression both both
```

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

Public CI checks the lock format with `--pins-only`. Before packaging, run
`FIDONT_REFERENCE_DIR=/path/to/conformance python3 -B vm-builder/qualification/check_reference.py`
from the VM repository root to compare the private checkout's runner digest.
The conformance workflow rebuilds that runner and verifies the digest.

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

Each runner starts with its own temporary store and SCP keys. The fixture checks the original guest store, keys and configuration by digest on exit. Integrity checks the factory GetInfo profile on both transports. The native expectations are pinned to this profile and must be reviewed when the factory metadata changes. Regression creates temporary non-discoverable credentials and verifies assertions on the opposite transport, including rejection of a corrupted signature for ES256 and both FN-DSA variants. Cleanup discards the temporary state. Each runner also creates a discoverable ES256 credential. A shared Node fixture drives restarts and reset. Rust and ECMAScript implement PIN changes, authenticated enumeration, user update and deletion separately over the USB adapter. Each runner verifies discovery and allow-list responses across both transports and restarts. The reference then runs seven original Mocha tests over HID. They cover GetInfo P-1 through P-3, key agreement P-1 for each PIN protocol, MakeCredential request P-1 and GetAssertion request P-1. A registered case only counts if Mocha reports it as passed. Each lifecycle checks live metadata against both transports at eleven checkpoints, including a persisted algorithm change. Deletion is verified before reset. The multi-account matrix exercises ES256 and both FN-DSA variants, stale updates, conflicts, disabled records, access changes and CCID policy. Each restart preserves the temporary store until its runner finishes. An interrupted fixture requires a new overlay.

## Attestation matrix

Use a fresh private qualification directory on Touchly2 with the tools and Node
trees described above. The build must have retained its QCOW2 files. Run the
following from that directory for each architecture, with Q pointing to this
checkout's vm-builder/qualification directory and INPUT containing the reviewed
reference.cjs, suite.json and reference-build.json.

```sh
for arch in arm64 amd64; do
    bash "$Q/qualify-attestation.sh" "$RUN" "$INPUT" "$arch" || exit 1
done
```

Each guest boots offline with a read-only test disk. It runs both headless
implementations over simulated USB with a fresh RAM store for each runner and
transport. Each run requests all 16 credential algorithms with no preference,
explicit mtc, none and packed. A captured transcript is not a verification
result. It contains test credential IDs. Keep it private and delete it after
host verification. Use Python with fido2 and a cryptography build that supports
ML-DSA-87. Copy each .evidence directory to the verification host and run

```sh
for arch in arm64 amd64; do
    python3 -B "$Q/attestation.py" "$arch.evidence" > "$arch.csv" || exit 1
    python3 -B "$Q/replay_attestation.py" "$arch.evidence/"*.ndjson || exit 1
done
```

The verifier checks selection, uniqueness, credential keys, RP hash, presence,
AAGUID, signatures, issuer pins, MTC key references against the reviewed
inventory, empty none statements and all 256 results per architecture.
The reader follows FIDOnt's existing 7-bit HID continuation wrap for large
certificates. This does not establish compatibility with other HID clients.
