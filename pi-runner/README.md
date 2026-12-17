# FIDOn't Standalone Authenticator for Raspberry Pi 5

Runs the **FIDOn't** (OpenSK CTAP 2.3) authenticator as a standalone native Linux application on a Raspberry Pi 5, supporting **all 16 algorithms** (P-256, Ed25519, Ed448, ES384, ES512, ES256K, experimental Brainpool ESB384/ESB512, RS256, ML-DSA-44/65/87, FN-DSA-512/1024, PQ/T composites `ML-DSA-65-ES384` `-56` & `ML-DSA-87-ES384` `-57`), MTC, `previewSign7` & `previewSign` (`ARKG-P256`/`ARKG-P384`/`ARKG-P521` and split ECDSA `-300`/`-301`/`-302`), persistent flash storage, `tools/configure.py` provisioning (`0x40`), and **both USB transports**:

1. **VirtualHere / Network Mode (`dummy_hcd` + `configfs`)**: Exposes `/dev/hidg0` on a virtual Linux USB bus (`dummy_udc.0`) so **VirtualHere USB Server** (`vhusbdarm64`) shares it over Ethernet/Wi-Fi to macOS, Windows, or Linux hosts.
2. **Direct USB-C Gadget Mode (`dwc2` + `configfs`)**: Exposes `/dev/hidg0` directly over the Pi 5's USB-C port so any host sees a standard hardware FIDO2 security key with zero host software.

---

## Quick Install on Raspberry Pi 5

Copy `fidont-pi-bundle.tar.gz` to your Pi 5, extract, and run `install-pi5.sh`:

```bash
tar -xzf fidont-pi-bundle.tar.gz
cd fidont-pi-bundle

# Network mode (VirtualHere) with Web UI + GPIO 17 button:
sudo ./install-pi5.sh --mode virtualhere --up-mode interactive --gpio-pin 17 --with-virtualhere

# Or Direct USB-C Gadget mode:
sudo ./install-pi5.sh --mode gadget --up-mode interactive --gpio-pin 17
```

---

## Wiring a Physical Touch Button (and Optional LED) on Pi 5

`fidont-pi` uses the Linux GPIO v2 character-device ABI and **auto-detects the Pi 5 RP1 controller (`pinctrl-rp1`)** across all kernels (`/dev/gpiochip4` or `/dev/gpiochip0`).

- **Touch Button (default `--gpio-pin 17`)**:
  - Wire a standard momentary pushbutton between **Pin 11 (GPIO 17)** and **Pin 9 (GND)**.
  - Internal pull-up + 20 ms kernel debounce + 250 ms cooldown are enabled automatically (no external resistor needed).
- **Optional Status / Wink LED (`--led-pin 27`)**:
  - Wire an LED + 330 Ω resistor between **Pin 13 (GPIO 27)** and **Pin 14 (GND)**.
  - Blinks when waiting for User Presence or on `CTAPHID_WINK`.

---

## Web UI & HTTP Control API

Open `http://<pi5-ip>:8080/` in any browser on your LAN to:
- See live HID connection & touch prompt status
- Click **Touch (Approve UP)** or **Deny** (works alongside the physical GPIO button!)
- Live-toggle between **Interactive** (button/web) and **Auto** (unattended conformance testing)
- Trigger a **USB Power-Cycle** (unbinds/rebinds the UDC cleanly)

Touch and Deny apply only to the current prompt. Wait for `waiting_for_up` in
`/api/status` before sending a decision. Idle touches are discarded. A queued
CCID operation reports processing while HID owns the prompt. Cancelling that
operation or resetting the card leaves the HID prompt active. After approval,
an operation may already be completing. Poll until the actual result arrives.

Scriptable REST endpoints:
- `GET /api/status`
- `GET /api/metadata` returns MDS3 JSON from the same committed snapshot as the
  dashboard. Add `?download=1` to download it. Pending configuration changes
  stay private until applied. If OpenSK cannot produce GetInfo, metadata
  returns HTTP 503 until the next successful snapshot. Encrypted GetInfo
  fields can differ between CTAP calls because OpenSK generates fresh IVs.
- `POST /api/touch`
- `POST /api/deny`
- `POST /api/mode?up=auto` or `POST /api/mode?up=interactive`
- `POST /api/power-cycle`
- `GET /api/credentials` lists the discoverable credentials stored on the
  authenticator. Add `?id=<hex credential ID>` for one credential. Each entry
  includes the RP ID, user handle and names, credential ID (hex and base64url),
  algorithm, credProtect level, credBlob size, largeBlobKey presence and
  whether the credential is enabled. Private keys are never returned.
- `POST /api/credentials?id=<hex>&action=delete|disable|enable&revision=<revision>` changes one
  credential immediately. A disabled credential stays in the store but is
  hidden from GetAssertion, CredentialManagement and excludeList checks until
  it is enabled again. Enabling fails with HTTP 409 if an enabled credential
  for the same RP and user handle exists, or if resident key storage is full.
  If CTAP is busy, for example waiting for a touch, the request fails with
  HTTP 503 and is not queued. A credential reset removes disabled credentials too.

---

### ECDSA encoding for server testing

Open the authenticator dashboard and find **ECDSA encoding · Server testing**. Use an isolated test device and RP. Normal operation uses DER.

* Enter an ASCII RP ID such as `example.org` and choose **Raw for next assertion**. This converts the next matching ECDSA assertion to fixed-width `r || s`. Registration, other RPs and non-ECDSA assertions leave it armed. It expires after two minutes.
* Choose **All ECDSA raw until disabled** and confirm to affect every RP, including ECDSA attestation and assertion responses. For ML-DSA-65/ES384 and ML-DSA-87/ES384, the ML-DSA prefix stays intact and the ES384 component becomes 96 bytes.
* Choose **Restore DER** in the warning banner to stop either mode. Both clear on authenticator service restart, including a reboot. Closing the browser leaves the authenticator running.

These controls leave presence checks, credential storage, certificate signatures and secure channel cryptography unchanged. Use DER for normal conformance runs. To check a test server, compare a successful DER assertion with a raw assertion from the same credential, then restore DER and confirm another ordinary assertion succeeds.

## Stored credentials

Adapted from [Tim Cappalli’s PR #1](https://github.com/ve7jtb/fidont-vm/pull/1).
Set FIDONT_CREDENTIAL_MANAGEMENT in /etc/default/fidont-pi and restart fidont-pi.
New VM images default to full. Raspberry Pi installations default to off.
Use read-only for inspection or full for inspection and changes.
Enable only on an isolated test system. Everyone who can reach the dashboard can use
the selected access level. This setting applies only to the stored credentials API.
It does not change dashboard authentication, factory reset, PIN policies, or host access.

Select Manage credentials beside Resident Keys. Filter by site, account, algorithm,
protection policy or state. Vacant slots count unused active slots. Disabled
records still use flash. GetInfo and the dashboard estimate how many new records
fit from free storage at 768 bytes per record, reserving 4 KiB for other updates
and limiting the result to vacant slots. Actual record sizes vary. Re-enabling
moves an existing record back without changing its creation order. Disabling
is a FIDOnt testing feature. Deletion is permanent.

For scripted changes use the revision from the most recent list response. HTTP 409
can indicate a stale list. Read the list again and review the target before retrying.
HTTP 403 indicates a disabled operation. An unreadable inventory returns HTTP 503.
Only committed changes terminate outstanding assertion and credential enumeration
sequences. Large blob transfers continue. The dashboard serializes inventory
requests and refreshes two seconds after each completes.

Use `fidont-provision-store --store PATH` to inspect active, disabled and total
counts. Use `--validate-release-store PATH` for a dedicated VM seed. This check
requires batch attestation and rejects user credentials and PINs. Use a freshly
provisioned seed. These checks do not certify erasure of old flash pages.

## Switching USB Modes Anytime

```bash
# Switch to VirtualHere over LAN (dummy_hcd):
sudo sed -i 's/^FIDONT_USB_MODE=.*/FIDONT_USB_MODE=virtualhere/' /etc/default/fidont-pi
sudo systemctl restart fidont-usb-gadget fidont-pi

# Switch to Direct USB-C Gadget (dwc2):
sudo sed -i 's/^FIDONT_USB_MODE=.*/FIDONT_USB_MODE=gadget/' /etc/default/fidont-pi
sudo systemctl restart fidont-usb-gadget fidont-pi

# Check status:
/usr/local/bin/fidont-usb-gadget.sh status
```

---

## Provisioning Certificates & AAGUID (`configure.py`)

Once attached to your host (either via VirtualHere or USB-C cable), run OpenSK's `tools/configure.py` exactly as you do with the nRF52840 board—the `0x40` vendor command is built into `fidont-pi` and persisted to `/var/lib/fidont/store.bin`.

## FN-DSA binary64 signing

The default build uses software division and square root with native binary64
addition and multiplication on ARM64 and AMD64. It verifies each FN-DSA
signature before returning it. The dashboard and `/api/status` report
`fndsa_float_profile` and `fndsa_self_check`. These are implementation details
and do not change COSE identifiers, GetInfo, or MDS metadata.

Run the two FN-DSA integration tests from this directory with any profile.

```sh
cargo test --locked --tests fndsa
cargo test --locked --tests --no-default-features --features fndsa-self-check fndsa
cargo test --locked --tests --features fndsa-float-emulated fndsa
```

The second command uses the native backend on ARM64 and AMD64. The third
selects full binary64 emulation, which takes precedence over hardened mode.
All modes use fresh OS randomness for signing. These profiles are experimental
and make no claim of FIPS 206 validation or constant-time execution.

The host-only PC/SC reader tool is opt-in. Build it on a host with PC/SC
development libraries using `cargo build --locked --features pcsc-client --bin fidont-ccid-client`.
The Pi authenticator and simulated CCID tests do not require these libraries.

### Factory policy

Set these values in `/etc/default/fidont-pi` and restart the service to load
them. The dashboard shows the loaded policy alongside the active settings.
Changing a reset default leaves the stored PIN policy and credentials intact.

| Setting | Default | Effect |
| --- | --- | --- |
| `FIDONT_FACTORY_PROFILE` | `enterprise` | With provisioned enterprise material, GetInfo advertises `ep` and configuration command 1. Reset disables attestation until enabled again. Set `consumer` to hide both immediately on startup and refuse activation without erasing provisioning. |
| `FIDONT_FACTORY_ALWAYS_UV` | `false` | Reset starts with Always UV disabled. Set `true` to start enabled after reset. |
| `FIDONT_FACTORY_MIN_PIN_LENGTH` | `4` | Integer from 4 through 63 applied on reset. AuthenticatorConfig can raise the active minimum. The raised value survives restarts and power cycles until reset. |

An authenticator reset **deletes credentials and the PIN**. Use an isolated
fixture to test these settings. Returning to enterprise mode can reveal a
previously stored enabled state if no reset occurred in the meantime.

### Dashboard attestation defaults

In **Attestation and MDS3 metadata**, choose **Packed** (initial default),
**None** or **MTC** independently for ordinary PQ credentials and eligible
enterprise requests. Each selector saves immediately. MTC needs a verified
anchor for the corresponding role. Changing a default does not reprovision
keys, replace certificates or change the advertised format inventory.

MakeCredential uses these defaults when key 0x0B is absent or an empty list.
A nonempty preference list retains OpenSK's normal negotiation. Ordinary
classical requests are unchanged. The enterprise default takes precedence
for an eligible enterprise request, including PQ credentials. None returns
an empty statement without the enterprise attestation flag.

The enterprise switch requires provisioned enterprise material. Enabling
can identify the device to eligible requesting parties. Disabling preserves
the enterprise key, certificate and selected default. GetInfo and dashboard
metadata report the current option as ep=true or ep=false on a provisioned
enterprise device. Consumer and unprovisioned devices omit ep. A busy authenticator rejects changes
until the active operation finishes. The settings survive restarts. CTAP
reset clears the format preferences (records 597 and 598) and enable flag.

### Provisioning, store migration and recovery

The dashboard reports self-attestation for an empty batch, and unknown for
a batch whose issuer cannot be established. Neither mode publishes a default
packed root. GetInfo remains available. Generated profiles are bound to the
stored certificate. For an externally provisioned Pi store, stop the runner
and use the offline utility with `--store store.bin --root-pem issuer.pem
--out updated.bin`. This optional operation requires OpenSSL and verifies the
leaf against the supplied single PEM issuer before binding it to the image.
The helper also derives the packed public key and compares it to the leaf's
SubjectPublicKeyInfo. This applies to raw packed keys and classical MTC pairs.
A mismatched classical replacement fails even without an issuer argument.
Keep the original file until the updated image is tested.
The two reference issuers are stored by SHA-256 fingerprint. Other external
issuer certificates can occupy up to 1,973 DER bytes across keys 37 and 39.
An oversized or unverified certificate leaves the original image unchanged.
The reader still accepts legacy single-record issuer profiles.

Pi stores use persistent keys 37 (profile), 38 (FIDONT01 geometry and
SHA-256 of logical records) and 39 (optional issuer continuation). This detects accidental damage to active records.
It does not authenticate the file. Legacy 16, 32 and 64 page images migrate
on first write or with `fidont-provision-store --store old.bin --migrate-store
--out updated.bin`. Use a separate output file. Six-page Nordic stores keep
their original format. Avoid using older writers on migrated images.

HTTP 202 responses for algorithm and attestation updates include a kind and
revision. Poll `GET /api/revision?kind=algorithms&revision=1` with the returned
values. Each kind retains 64 outcomes in memory. Queued edits may be merged
into a successor revision. Terminal states are committed, failed or superseded.
Restart clears the history.

The Touchly2 builder verifies all requested outputs and their manifest before
activating a deployment. Native-only builds check just the ARM64 binaries.
Touchly2 deployment stops the service and saves a protected recovery directory
under `/var/backups/fidont-deploy`. It includes secrets. Restrict access to root.
After an interrupted upgrade, keep the service stopped and run
`sudo python3 -I scripts/deploy_state.py recover BACKUP_DIRECTORY` from the
matching runner tree. Verify the restored version and start the service.
If state has changed since migration, preserve both copies and reconcile
manually. Automated recovery will refuse to overwrite later changes.

Deployment journal format 4 snapshots the gadget and VirtualHere units,
stages all three executables and verifies the
candidate store across two offline startups before migration. Recovery refuses
unrecognized executables. Format 3 journals remain recoverable. Existing
VirtualHere units lose the obsolete ordering after the gadget on deployment
and in guest images. Local command paths are preserved. Deployment reloads
systemd and checks the effective ordering before restarting the runner.
Invalid stored algorithm lists require restoring a known good store.

The Pi and VM dynamic metadata describe software key and matcher protection.
Protocol versions follow GetInfo. The optional overall cryptographic strength
is omitted because the experimental profiles have no established common value.

USB profile switching requires an active gadget and the matching gadget script.
It verifies the bound USB interfaces before saving settings. Failure triggers
an attempt to restore the previous runtime profile.

Dashboard status uses cached network discovery and a background daemon probe with a two-second timeout.
When no result is available, the dashboard shows UNKNOWN and the status API
returns `daemon_status_known=false`.

The Touchly2 builder locks and snapshots the base images, verifies the
snapshots, and binds the verified packed issuer only in the guest copies.
Check a provisioned guest from the bundled pi-runner directory with

```sh
fidont-provision-store --vm-mtc STORE > guest.mtc
fidont-provision-store --vm-metadata STORE | python3 -B scripts/vm_metadata.py --mtc-evidence guest.mtc
```

Both commands read the same store. The VM metadata envelope and every proof
record carry the store SHA-256. The verifier also matches each proof AAGUID
to GetInfo. Publication requires evidence. Use plain `--metadata STORE` for a
standalone statement without the verification envelope.
The proof check derives the public key from each provisioned MTC credential
and reconstructs its subtree using the stored descriptor and AAGUID.
The normal metadata path must resolve the issuer after reopening the store.
Using `--metadata STORE --root-pem issuer.pem` is diagnostic only.
Add `--write` to the Python command to validate the full set and exchange
the staged metadata directory atomically on macOS or Linux. Refreshing
requires directory exchange support and write access to the parent.
The publisher validates the algorithm list, versions, AAGUID, firmware,
attestation formats and attachment hints against GetInfo. Writers serialize
through a lock on the parent directory. If an external edit races the swap,
inspect the preserved directory reported by the error before retrying.
Distributed statements omit per-request encrypted fields and remaining capacity.

A first deployment stages a missing store or SCP identity in the protected
backup directory before startup. Recovery removes a newly created live file
only if its bytes still match the staged version. Keep that backup private.
USB mode changes verify the bound controller and requested services before
saving settings. Stopping USB preserves the startup mode.

### Store ownership and deployment checks

The runner and provisioning tools use a sibling lock file (for example,
`store.bin.lock`). Stop the runner before editing its store offline. Leave the
lock file in place. The runner also checks for independent store changes
before overwriting a saved image.

The Touchly2 deployment script supports the standard store and SCP key paths.
It rejects custom paths before stopping the service. An invalid existing SCP
identity must be recovered from backup. Use the provisioning helper's
`--validate-scp PATH` to check it without writing. Rebuild older prebuilt
helpers to include the version and OpenSK commit in their identity markers.

For composite USB, `ccid_connected` indicates successful controller binding
and endpoint setup. Check `ccid_host_enabled` separately for host enablement.

### Upgrades and offline provisioning

On an existing systemd installation, `install-pi5.sh` keeps the installed
configuration and units and uses the Touchly2 deployment journal. Both upgrade
paths require a running service, both state files and an active USB mode.
A fresh install creates a one-use store.initialize marker. VM images use seeded
initialization and require a provisioned store. Normal starts refuse missing state.
Restore the original files from backup if either disappears. After a deferred reboot the runner checks GetInfo and USB readiness before clearing the pending marker. If it remains, rerun the same installer. If you stopped USB in the dashboard, select
the desired transport before upgrading. A fresh install can still require a
reboot to enable the gadget controller.

Pass a filename after every path option. Omitting `--out` entirely selects
in-place editing for issuer and classical updates. Migrations require a new
output file. A vendor AAGUID change must agree with the staged batch certificate.
Live metadata only includes MTC anchors for independently verified roles.

## Recovering legacy test attestation

The offline helper recognizes the exact signed FIDOnt P-521 test certificate
issued by the project's ML-DSA-87 packed root. It checks the AAGUID and public
key before restoring the issuer binding. Unknown or mismatched identities
are refused. Use a quiesced backup in a private directory. Both commands
require a fresh output path and leave the input untouched.

```sh
fidont-provision-store --repair-packed legacy.bin packed.bin
fidont-provision-store --restore-dual packed.bin verified-factory.bin dual.bin
fidont-provision-store --metadata dual.bin
```

Use the reviewed FIDOnt test factory seed with matching AAGUID and pinned
batch MTC proof. The second step keeps the old classical key and leaf as
the packed fallback, imports the seed's batch MTC material and rebinds
the profile. It checks all records outside the batch, profile and image
seal against the input before publishing a new file. More certificate
data reduces the available credential capacity. These shared test
identities are suitable only for test devices. Never ship a device store
as a factory seed.
