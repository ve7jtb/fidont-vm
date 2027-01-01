# FIDOn't CTAP 2.3 — Multi-Hypervisor Virtual Authenticator (`arm64` & `amd64`)

A compact (~120 MB), ready-to-run Debian Trixie `minbase` virtual machine appliance (`arm64` and `x86_64`) that runs **FIDOn't** (OpenSK CTAP 2.3 standalone authenticator) with a built-in Web Dashboard (`:8080`) and live transport switching between **VirtualHere (`:7575`)** and **Direct USB/IP (`:3240`)**.

Pre-built packages are provided for **VMware Fusion & Workstation**, **UTM**, **Oracle VirtualBox**, **QEMU / KVM**, and **Raspberry Pi 5 / Pi 3B+**.

---

## Architecture Overview

```mermaid
flowchart LR
    subgraph Host["Host Machine (macOS / Windows / Linux)"]
        Browser["Browser / Scripts\nhttp://<vm-endpoint>:8080"]
        VHClient["VirtualHere Client\n<vm-endpoint>:7575"]
        USBIPClient["Linux / Windows usbip\n<vm-endpoint>:3240"]
    end

    subgraph VM["FIDOn't Virtual Appliance (512 MB RAM, 2 vCPU)"]
        FIDONT["fidont-pi\nOpenSK CTAP 2.3 + HTTP UI"]
        HIDG["/dev/hidg0\nconfigfs FIDO2 HID (18d1:0239)"]
        UDC_VH["dummy_hcd / usbip-vudc\nVirtualHere Mode"]
        UDC_IP["usbip-vudc + usbipd\nDirect USB/IP Mode"]

        FIDONT <--> HIDG
        HIDG <--> UDC_VH
        HIDG <--> UDC_IP
    end

    Browser <-->|"REST API & Touch / Debug"| FIDONT
    VHClient <-->|"TCP :7575"| UDC_VH
    USBIPClient <-->|"TCP :3240"| UDC_IP
```

---

## Supported CTAP 2.3 Capabilities

- **Post-Quantum, Composite & Classical Algorithms (16 total)**:
  - Post-Quantum: `ML-DSA-44` (`-48`), `ML-DSA-65` (`-49`), `ML-DSA-87` (`-50`), `FN-DSA-512` (`-59`), `FN-DSA-1024` (`-60`) (`draft-ietf-cose-falcon-07`)
  - PQ/Traditional Composites (`draft-ietf-jose-pq-composite-sigs-07`): `ML-DSA-65-ES384` (`-56`), `ML-DSA-87-ES384` (`-57`)
  - Classical: `ES256` (P-256), `ES384` (P-384), `ES512` (P-521), `ES256K` (secp256k1), `EdDSA` (`Ed25519` & `Ed448`), `RS256`
  - **Experimental Classical (Brainpool RFC 5639 / RFC 9864)**: `ESB384` (`brainpoolP384r1`, COSE `-267`, `crv: 258`) and `ESB512` (`brainpoolP512r1`, COSE `-268`, `crv: 259`)
    > **⚠️ Experimental / Side-Channel Notice:** OpenSK's `ESB384`/`ESB512` signer applies constant-time limb range & low-`S` checks, fixed 8-candidate RFC 6979 Step `h` batching, per-signature RFC 6979 §3.6 RNG hedging, projective `Z`-blinding, and multiplicative `(k·b)⁻¹` / `(b·r)·d` blinding, but has **not** undergone formal physical or microarchitectural side-channel review. Treat Brainpool signing as **experimental** (for CTAP 2.3 / WebAuthn conformance and interoperability testing only).
- **CTAP 2.3 Extensions & Features**:
  - Merkle Tree Certificates (`MTC`), `previewSign7` (v7, `7-SNAPSHOT-2026-12-09T13:12`) & `previewSign` (v4) with P-256 / P-384 / P-521 full-message (`ESP256`/`ES256`, `ESP384`/`ES384`, `ESP512`/`ES512`), `draft-ietf-cose-split-signing-algs-02` split (`-300`, `-301`, `-302`), and `ARKG-P256` / `ARKG-P384` / `ARKG-P521` (`-65539`, `-65540`, `-65541`), Enterprise Attestation, `credProtect`, `hmac-secret` / `hmac-secret-mc`, `largeBlobs`, `minPinLength`, Client PIN, and up to `150` discoverable resident credentials.
- **USB CTAPHID + USB Smart Card (`CCID`) with GlobalPlatform `SCP11b` & Experimental `EXP-GP-KEM`**:
  - Supports **Composite (`CTAPHID` + `CCID`)**, `ccid`-only, and `hid`-only USB gadget profiles.
  - Exposes official FIDO2 ISO 7816 Applet AID **`A0000006472F0001`** and GlobalPlatform ISD **`A000000151000000`** with Extended-Length APDUs (`up to 64 KiB`).
  - Supports classical **`SCP11b`** (`P-256`, `AES-128`/`AES-256`) and FIDOnt's **experimental GP-style post-quantum/hybrid KEM channel (`EXP-GP-KEM` — `ML-KEM-768 + ML-DSA-65`, `Hybrid P-256 + ML-KEM-768`, `ML-KEM-1024 + ML-DSA-87`; distinct from normative GlobalPlatform `SCP12`)**, scoped exclusively to FIDOnt and its browser/test-client adapter.
  - **CTAP 2.3 Smartcard Touch User Presence (`UP`):** Because FIDOnt supports an explicit touch gesture (Pi 5 BCM GPIO 17 button + `:8080` Web Touch UI), CCID ceremonies enforce interactive touch by default (`UpMode::Interactive`) rather than treating `ICC_POWER_ON` / card insertion as implicit UP—emitting standard CTAP 2.3 §11.3.2 `0x9100` (`[0x02]` `STATUS_UPNEEDED`) responses for `NFCCTAP_GETRESPONSE` (`80 11` / `84 11`, including `P1=0x11` cancel) and USB CCID `TimeExtension` (`bStatus=0x80`) packets for synchronous `P1=0x00` hosts.
- **Pre-Provisioned Out of the Box**:
  - Ships with test batch & enterprise attestation certificates loaded in `/var/lib/fidont/store.bin` (`pin_set: false`): **ML-DSA-87 Root CA** with **ML-DSA-44/65/87 MTC** batch & enterprise certificates for post-quantum algorithms, plus an **RSA-4096 Root CA** issuing an **RSA-4096 (`sha512WithRSAEncryption`) leaf certificate over a NIST P-521 (`ES512`, COSE `-36`) batch key** for classical non-PQ algorithms. Re-provision anytime with OpenSK's `tools/configure.py` (`0x40` vendor command) or `fidont-provision-store`.
- **FIDO MDS3 Metadata Statement Included (`./metadata/`)**:
  - [`metadata/fidont_mds3_metadata.json`](./metadata/fidont_mds3_metadata.json) *(also [`metadata_mldsa_all_mtc.json`](./metadata/metadata_mldsa_all_mtc.json))* — FIDO Metadata Service v3 (`schema: 3`) statement matching the pre-provisioned VM authenticator (`aaguid`: `deadbeef-0000-0000-0000-deadbeef0000`, `authenticatorVersion`: `260`, all 16 algorithms, MTC batch & enterprise attestation root certificates). For customized instances use `GET /api/metadata`. The VM builder checks the stable fields against both guest stores. Load the supplied VM statement into the **FIDO CTAP 2.3 Conformance Test Tool** or Relying Party WebAuthn/MDS3 verifiers.
  - [U2F MDS3 statement](./metadata/metadata_u2f.json) for the default CTAP1 P-256 fallback (also the generated P-256 batch with P-256 issuer). Match the attestation certificate public-key identifier, not an AAGUID. Download from `/api/metadata/u2f?download=1`. This static **test-only** statement does not follow custom batch keys or alternative issuers and is not a public MDS listing.
  - Variant per-level MDS statements (`metadata_mldsa44_mtc.json`, `metadata_mldsa65_mtc.json`, `metadata_mldsa87_mtc.json`) and public MTC trust anchor descriptors (`mtc_batch_trust_anchor.json`, `enterprise_mtc_trust_anchor.json`) are also included under [`./metadata/`](./metadata/).

---

## Downloadable Release Packages

Pick the archive matching your host CPU (`arm64` for Apple Silicon / ARM64 hosts; `amd64` for Intel/AMD x86_64 hosts):

| Hypervisor | Apple Silicon / ARM64 | Intel / AMD (`x86_64`) | Notes |
| :--- | :--- | :--- | :--- |
| **VMware Fusion / Workstation** | `FIDOnt-CTAP23-arm64.vmwarevm.zip` | `FIDOnt-CTAP23-amd64.vmwarevm.zip` | Unzip & run via GUI or `vmrun ... nogui` (`open-vm-tools` included) |
| **UTM (macOS)** | `FIDOnt-CTAP23-arm64.utm.zip` | `FIDOnt-CTAP23-amd64.utm.zip` | Double-click `.utm`; auto-forwards `18080`, `7575`, `3240` on `127.0.0.1` |
| **OVA (VMware / VirtualBox / Proxmox)** | `FIDOnt-CTAP23-arm64.ova` | `FIDOnt-CTAP23-amd64.ova` | Standard OVF appliance (`512 MB` RAM, UEFI) |
| **QEMU / KVM / libvirt** | `FIDOnt-CTAP23-arm64.qcow2.xz` | `FIDOnt-CTAP23-amd64.qcow2.xz` | Raw compressed VirtIO/NVMe UEFI disk (`qemu-guest-agent` included) |
| **Provisioning & Cert Tools** | `fidont-tools.tar.gz` | `fidont-tools.tar.gz` | Cross-platform `configure.py`, `fidont-provision-store` (`macOS` + `Linux` `arm64`/`x64`), P-256/P-521/ML-DSA certs & MDS3 JSONs |
| **Raspberry Pi Bundle** | `fidont-pi-bundle.tar.gz` | — | Full Pi 5 / Pi 3B+ installer, offline Rust crates, `fidont-pi`, and provisioning tools |

### Default Credentials
- **Console Login**: username `root`, password `fidont`
- **mDNS Hostname**: `fidont-vm.local`
- **Web Dashboard**: `http://<guest-ip>:8080/` *(or `http://127.0.0.1:18080/` in UTM / QEMU user-net)* — no password required
- **Stored credentials** — New VM images default to `FIDONT_CREDENTIAL_MANAGEMENT=full`. Anyone who can reach the dashboard can view, disable, enable or delete stored credentials through **Resident Keys → Manage credentials**. Keep the VM on a trusted network. To restrict access, set the value to `read-only` or `off` in `/etc/default/fidont-pi` and restart `fidont-pi`.

---

## Quick Start with `bin/fidont-vm` (Unified Runner CLI)

The included `./bin/fidont-vm` wrapper controls **VMware (`vmrun`)**, **UTM (`utmctl`)**, **VirtualBox (`VBoxManage`)**, and **QEMU** from a single CLI:

```bash
# Start headless (auto-detects VMware, UTM, VirtualBox, or QEMU):
./bin/fidont-vm start

# Or target VMware Fusion/Workstation explicitly:
./bin/fidont-vm --provider vmware --vm ./FIDOnt-CTAP23-arm64.vmwarevm/FIDOnt-CTAP23-arm64.vmx start

# Inspect live authenticator & USB transport status:
./bin/fidont-vm status

# Open the Web UI in your default browser:
./bin/fidont-vm open

# Switch between VirtualHere (:7575) and Direct USB/IP (:3240):
./bin/fidont-vm usb-mode usbip
./bin/fidont-vm usb-mode virtualhere

# Toggle User Presence mode (interactive button/web vs auto-approve for CI/conformance):
./bin/fidont-vm up-mode auto
./bin/fidont-vm up-mode interactive

# Trigger a virtual touch or stream live CTAP logs:
./bin/fidont-vm touch
./bin/fidont-vm logs --follow

# Graceful shutdown:
./bin/fidont-vm stop
```

---

## Hypervisor-Specific Setup

### 1. VMware Fusion (macOS) & VMware Workstation (Windows / Linux)
1. Extract `FIDOnt-CTAP23-arm64.vmwarevm.zip` (Apple Silicon) or `FIDOnt-CTAP23-amd64.vmwarevm.zip` (`x86_64`).
2. Start headless with `vmrun` (or open in the VMware GUI):
   ```bash
   # macOS (VMware Fusion):
   "/Applications/VMware Fusion.app/Contents/Library/vmrun" -T fusion start \
     FIDOnt-CTAP23-arm64.vmwarevm/FIDOnt-CTAP23-arm64.vmx nogui

   # Query the guest IP via open-vm-tools:
   VM_IP=$("/Applications/VMware Fusion.app/Contents/Library/vmrun" -T fusion getGuestIPAddress \
     FIDOnt-CTAP23-arm64.vmwarevm/FIDOnt-CTAP23-arm64.vmx -wait)
   echo "Web UI: http://${VM_IP}:8080/  |  VirtualHere: ${VM_IP}:7575  |  USB/IP: ${VM_IP}:3240"
   ```
   *(On Windows/Linux VMware Workstation, replace `-T fusion` with `-T ws`.)*

#### ARM64 OVA import on Apple silicon

Use the VMware ZIP for v0.2.15. Its published ARM64 OVA lacks an explicit
ARM guest type. Fusion 26's OVF Tool 5.0 can also turn an explicit ARM
guest type into `other` during import, which Fusion treats as x86.

For an ARM64 OVA built with the updated packager, verify the release checksum
and run this command from the repository with Python 3.11 or later. Choose a
destination directory that does not exist yet.

```bash
python3 vm-builder/package-all.py --import-arm64-ova FIDOnt-CTAP23-arm64.ova ./fusion-import
```

The command checks the ARM descriptor, imports the disk using Fusion's OVF
Tool and restores the ARM Debian guest type if the tool returned `other`.
It prints the VMX path without starting the guest. Open the resulting
`.vmwarevm` bundle in Fusion or start the VMX with `vmrun` as above.

### 2. UTM (macOS)
1. Extract `FIDOnt-CTAP23-arm64.utm.zip` and double-click `FIDOnt-CTAP23-arm64.utm` to register in UTM, then click **Play** (or `./bin/fidont-vm --provider utm start`).
2. UTM's emulated network automatically forwards host ports:
   - **Web Dashboard**: `http://127.0.0.1:18080/`
   - **VirtualHere USB Server**: `127.0.0.1:7575` *(forwards to guest `:7575`)*
   - **Direct USB/IP**: `127.0.0.1:3240`
3. **Add the VirtualHere USB Server manually (required for UTM Emulated mode)**:
   Because UTM's user-mode NAT (`SLIRP`) does not pass multicast Bonjour/mDNS traffic, VirtualHere Client will **not** auto-discover the UTM VM. Start the VM first, wait ~10s until `http://127.0.0.1:18080/` loads, then add it once in VirtualHere Client:
   - **GUI**: Right-click **USB Servers** → **Specify USB Server...** → **Add** → enter `127.0.0.1:7575` *(or `127.0.0.1`)* → **OK**.
   - **CLI**:
     ```bash
     /Applications/VirtualHereUniversal.app/Contents/MacOS/VirtualHereUniversal -t "MANUAL HUB ADD,127.0.0.1:7575"
     ```
   - *(Note: Unlicensed VirtualHere servers only permit **Use this Device** over TCP on standard port **`7575`** or VirtualHere's built-in alternate port **`17570`**. If host port `7575` is already bound on your Mac, change the UTM Port Forward Host Port to **`17570`** — do not use arbitrary custom ports, which trigger `You need to purchase a license for your Server`.)*

### 3. VirtualBox / Proxmox / ESXi (`.ova`)
1. Import `FIDOnt-CTAP23-amd64.ova` or `FIDOnt-CTAP23-arm64.ova`:
   ```bash
   VBoxManage import FIDOnt-CTAP23-amd64.ova --vsys 0 --vmname FIDOnt-CTAP23-amd64
   VBoxManage startvm FIDOnt-CTAP23-amd64 --type headless
   ```
2. Reach the appliance via `http://fidont-vm.local:8080/` (Bridged/Host-Only) or check the VM console banner for its DHCP IPv4 address.

---

## Attaching the Virtual USB Security Key to Your Host

### Option A: VirtualHere (`:7575`) — macOS, Windows & Linux
- **No account or registration required**: Neither the VirtualHere Server inside the VM nor the VirtualHere Client on your host requires an account, login, or internet access. Unlicensed VirtualHere supports sharing **1 USB device** indefinitely over local TCP on port **`7575`** *(or `17570`)*.
- **Pre-configured server settings (`/usr/local/etc/virtualhere/config.ini`)**:
  ```ini
  ServerName=FIDOnt VM
  AllowedDevices=18d1
  UseAVAHI=1
  ```
  `AllowedDevices=18d1` restricts sharing strictly to the virtual FIDOn't FIDO2 gadget (`18d1:0239` bound on kernel `dummy_udc.0`), ignoring emulated VM input devices so it stays cleanly within the single-device slot, while `UseAVAHI=1` advertises the hub over mDNS/Bonjour (`avahi-daemon`).

1. Ensure the VM is in **VirtualHere** mode (the default on boot).
2. Open the standalone **VirtualHere Client** binary on your host and connect the hub:

   > [!IMPORTANT]
   > **When you MUST add the VirtualHere USB Server manually (`Specify USB Server... → Add`):**
   > Bonjour/Avahi auto-discovery (`UseAVAHI=1`) only works on **Bridged LAN** networks. You **must** manually add the server address whenever multicast mDNS cannot cross the network boundary:
   > - **UTM / QEMU (Emulated NAT)**: Add **`127.0.0.1:7575`** *(or `<host-ip>:7575` from another machine)*
   > - **VMware / VirtualBox Host-NAT** *(if auto-discovery doesn't appear)*: Add **`<vm-ip>:7575`** *(e.g. `172.16.80.128:7575`)*
   > - **Cross-subnet / VPN / Tailscale**: Add **`<routable-ip>:7575`** *(use port `7575` or `17570` so unlicensed VirtualHere allows `Use this Device`)*

   - **How to add a server manually in VirtualHere Client GUI**:
     Right-click **USB Servers** → **Specify USB Server...** → **Add** → type `<ip>:7575` (e.g., `127.0.0.1:7575` for UTM or `<vm-ip>:7575` for VMware) → **OK**.
   - **Or add via CLI on macOS**:
     ```bash
     /Applications/VirtualHereUniversal.app/Contents/MacOS/VirtualHereUniversal -t "MANUAL HUB ADD,127.0.0.1:7575"
     /Applications/VirtualHereUniversal.app/Contents/MacOS/VirtualHereUniversal -t "LIST"
     ```
3. Right-click **`Wasefire FIDOnt (VM)`** (`18d1:0239`) and select **Use this Device** *(or **Auto-Use this Device** to reconnect automatically across CTAP power-cycles)*.

### Option B: Direct USB/IP (`:3240`) — Linux & Windows (`usbip-win2`)
1. Switch the VM to **Direct USB/IP** mode in the Web UI (`http://<endpoint>/`) or via CLI:
   ```bash
   ./bin/fidont-vm usb-mode usbip
   ```
2. Attach from a Linux host:
   ```bash
   usbip list -r <vm-ip-or-127.0.0.1>
   sudo modprobe vhci-hcd
   sudo usbip attach -r <vm-ip-or-127.0.0.1> -d usbip-vudc.0
   ```

---

## Connecting When the VM Runs on Another Host

When the VM runs on **Host A** (e.g., a Mac mini, Linux KVM box, Proxmox/ESXi server, or Windows workstation) and your browser / VirtualHere / `usbip` client runs on **Host B**, still **no account is needed** — expose the VM over TCP using either Bridged networking or NAT port forwarding:

### 1. Bridged Networking (Simplest on a Trusted LAN)
Switch the VM's network adapter from `NAT` / `Emulated` to **Bridged** in VMware, UTM, VirtualBox, or KVM/Proxmox:
- The VM obtains its own LAN IP via DHCP (displayed on the VM console banner) and advertises **`fidont-vm.local`** via mDNS.
- From **Host B**:
  - **VirtualHere Client**: Auto-discovers **`FIDOnt VM`** automatically via Bonjour/Avahi, or right-click **USB Servers** → **Specify USB Server...** → **Add** `<vm-lan-ip>:7575`.
  - **Direct USB/IP**: `sudo usbip attach -r <vm-lan-ip> -d usbip-vudc.0`
  - **Web Dashboard**: `http://fidont-vm.local:8080/` or `http://<vm-lan-ip>:8080/`

### 2. NAT + Port Forwarding via Host A's IP
Useful when Wi-Fi or corporate switch policies block bridged guest MAC addresses:
- **UTM (`FIDOnt-CTAP23-*.utm`)**:
  - Ports **`7575 -> 7575` (VirtualHere)** and **`3240 -> 3240` (USB/IP)** are bound to `0.0.0.0` out of the box, so **Host B** can connect directly to `<host-a-ip>:7575` (VirtualHere) or `<host-a-ip>:3240` (`usbip`) once allowed through Host A's OS firewall.
  - Port **`18080 -> 8080` (Web UI)** defaults to `127.0.0.1` so the unauthenticated Touch / Factory-Reset console is not exposed on untrusted networks by default. To reach it from **Host B**, either clear **Host Address** (`127.0.0.1` → blank) in UTM's **Network → Port Forward** settings, or use an SSH tunnel (`ssh -L 18080:127.0.0.1:18080 <host-a>`).
- **VMware / VirtualBox NAT**:
  - Forward host TCP ports `18080 -> <vm-ip>:8080`, `7575 -> <vm-ip>:7575` *(or `17570 -> <vm-ip>:7575` if `:7575` is bound)*, and `3240 -> <vm-ip>:3240` on Host A, then point **Host B** at `<host-a-ip>:7575` or `<host-a-ip>:3240`.

> [!WARNING]
> The Web UI (`:8080`), VirtualHere (`:7575`), and USB/IP (`:3240`) intentionally have no authentication for local/CI test automation. Only expose them on a trusted LAN or over an encrypted VPN/SSH tunnel (such as Tailscale).

---

## Web UI, REST API & Logging

### REST Endpoints
| Method & Path | Description |
| :--- | :--- |
| `GET /api/status` | Full JSON telemetry (AAGUID, certs, resident keys, PIN retries, UDC, VirtualHere/USB-IP status) |
| `POST /api/touch` | Approve pending User Presence check |
| `POST /api/deny` | Decline pending User Presence check |
| `POST /api/mode?up=auto\|interactive&delay_ms=0` | Switch between interactive touch and unattended auto-approve |
| `POST /api/usb-mode?mode=virtualhere\|usbip` | Dynamically switch virtual USB transport inside the VM |
| `POST /api/usb-profile?profile=composite\|ccid\|hid` | Switch USB interface profile (`CTAPHID+CCID`, `CCID`-only, or `HID`-only) |
| `POST /api/ccid-security?policy=optional\|require-scp\|require-scp11b\|require-exp-pqc` | Configure CCID secure-channel enforcement (`SCP11b` / experimental `EXP-GP-KEM` / cleartext) |
| `GET /api/scp-trust-anchor` | Hex-encoded DER Root CA certificates for `SCP11b` and experimental `EXP-GP-KEM` suites |
| `POST /api/service?target=virtualhere\|usbip&action=start\|stop\|restart` | Control transport daemons directly |
| `POST /api/debug?enable=true\|false` | Toggle verbose CTAP HID / CBOR packet logging |
| `GET /api/logs?since=<seq>` | Poll structured in-memory log ring buffer (latest `500` lines) |
| `POST /api/logs/clear` | Clear the in-memory log ring buffer |
| `POST /api/power-cycle` | Unbind/rebind UDC and trigger CTAP cold boot |
| `POST /api/soft-reboot` | Reset ephemeral CTAP RAM state while preserving `/var/lib/fidont/store.bin` |
| `POST /api/factory-reset` | Wipe stored credentials, PIN & `largeBlobs` while keeping provisioned certs |
| `GET /api/touchly/status` | Physical USB devices (`lsusb`/sysfs), VirtualHere `AllowedDevices`, and Touchly script state on Raspberry Pi hosts |
| `POST /api/touchly/config` | Persist `touch.py` (`--pin`, `--mode`, `--hold`, `--interval`, `--max-duration`) & `pi_usbmon_capture.py` flags to `/etc/default/touchly` and `~/touchly/touchly.env` |
| `POST /api/touchly/vh-devices?vids=...` | Safely stop `vhusbd`, update `AllowedDevices=` (`1050`, `18d1`, `all`, or custom VIDs), and restart VirtualHere |
| `POST /api/touchly/action?cmd=touch\|repeat\|release\|status` | Trigger `touch.py` capacitive touch actions on the attached physical authenticator |
| `POST /api/touchly/daemon?cmd=start\|stop\|arm\|trigger\|cancel` | Control managed `touch.py daemon` (`ARM` pre-arms until `usbmon` sees `UP_NEEDED`) |
| `POST /api/touchly/usbmon?action=start\|stop\|restart` | Control background `pi_usbmon_capture.py` monitor (+ `GET /api/touchly/capture.csv` / `.pcap` downloads) |
| `POST /api/touchly/power?action=status\|cycle\|off\|on` | Control physical Pi USB socket VBUS power via `power` / `uhubctl` |

### Where Logs Go
To keep the stripped disk image tiny and wear-free, logs are stored strictly in RAM:
1. **Host HTTP Console & API**: Live viewer at `http://<endpoint>/` and JSON feed at `GET /api/logs?since=0` (`500`-line ring buffer).
2. **Inside the Guest (`systemd-journald` volatile RAM, `16 MiB` cap)**:
   - `journalctl -u fidont-pi -f` — Authenticator events & CTAP CBOR debug trace
   - `journalctl -u fidont-usb-gadget` — `dummy_hcd` / `usbip-vudc` / `usbipd` transport logs
   - `journalctl -u virtualhere -f` — VirtualHere server logs
   - `dmesg -w` — Kernel USB gadget & `vhci_hcd` events

---

## Configuring Attestations (`fidont-tools.tar.gz`)

Download and extract `fidont-tools.tar.gz` from [GitHub Releases](https://github.com/ve7jtb/fidont-vm/releases/latest):

```bash
curl -fLO https://github.com/ve7jtb/fidont-vm/releases/latest/download/fidont-tools.tar.gz
tar -xzf fidont-tools.tar.gz
cd fidont-tools
```

1. **Live over USB CTAPHID (`0x40`) from macOS / Linux / Windows (`tools/configure.py`):**
   ```bash
   python3 -m venv .venv && .venv/bin/pip install -r tools/requirements.txt

   # Dual MTC (ML-DSA) + standard P-256 (ES256) classical fallback + Enterprise attestation:
   .venv/bin/python tools/configure.py \
     --certificate crypto_data_mldsa44/fidont_cert.pem \
     --private-key crypto_data_mldsa44/fidont.key \
     --aaguid crypto_data_mldsa44/aaguid.txt \
     --mtc \
     --classical-certificate crypto_data_mldsa44_p256/fidont_cert.pem \
     --classical-private-key crypto_data_mldsa44_p256/fidont.key \
     --enterprise
   ```
2. **Offline or directly inside the `fidont-vm` / Pi console (`bin/fidont-provision-store`, no Python or Cargo required):**
   `./bin/fidont-provision-store` auto-dispatches static `linux-arm64`, static `linux-amd64`, `darwin-arm64`, or `darwin-x64` binaries:
   ```bash
   # Inspect current store.bin:
   ./bin/fidont-provision-store --store /var/lib/fidont/store.bin

   # Swap classical fallback batch key/cert (e.g. to P-256 ES256 or P-521 ES512) while preserving resident keys & PIN:
   systemctl stop fidont-pi
   ./bin/fidont-provision-store --store /var/lib/fidont/store.bin \
     --classical-key-cbor crypto_data_mldsa44_p256/ckey.cbor \
     --classical-cert-der crypto_data_mldsa44_p256/fidont_cert.der
   systemctl start fidont-pi
   ```

---

## Building in an ARM64 Linux UTM guest on a Mac

Keep the UTM disk on persistent storage. The Linux user owns
`~/fidont-builds` inside that disk. Use separate directories for public
outputs and private test images. Keep hardware credentials out of both.

Install the pinned Rust toolchain and both GNU Linux targets from
`pi-runner/rust-toolchain.toml`. Ubuntu also needs build-essential, Python
3.11 or newer, gcc-x86-64-linux-gnu, libc6-dev-amd64-cross, qemu-utils,
mtools, dosfstools, e2fsprogs, fdisk, util-linux and xz-utils.
Place both trusted qcow2 base images and BASE_IMAGES.sha256 in inputs/.
Put the Linux arm64 and x64 Node 24.22.0 archives and their extracted
directories in runtime/. Use the matching builder and source bundle as below.

```bash
cd ~/fidont-builds
bin/build-touchly2.sh --mac-utm inputs/fidont-pi-bundle.tar.gz
```

The UTM option includes public Rust tests by default, requires verified
base images and rejects deployment. The ordinary Touchly2 invocation is unchanged.

## Building on Touchly2

Run the persistent builder as the build user on Touchly2. Pass the new vendored
Pi source archive explicitly. Generate it with `pi-runner/package-bundle.sh`
from the matching checkout. The installed builder must match the bundled
`vm-builder/build-touchly2.sh` byte for byte. Rebuild older archives and
update the installed script together. The separate `builder_sha256` covers
image construction, packaging and deployment scripts.

For UTM use the same validated arm64 disk as QEMU. The image builder
requires a dedicated release seed containing only attestation material,
AAGUID and issuer profile. It exports those records into a fresh store
and authorizes SCP identity creation on first boot. Never use a live store.

```bash
cd ~/fidont-builds
bin/build-touchly2.sh inputs/fidont-pi-bundle.tar.gz
```

Each invocation retains its archive, extracted source and outputs under
`runs/<unique-id>/{source.tar.gz,source,out}`. Cargo reuses `cache/`.
The default build updates copies of the two `inputs/fidont-ctap23-{arm64,amd64}.qcow2`
base images and requires sudo for loop mounts. Successful verification removes
the current run's raw disks and reconstruction directories. Use
`--keep-intermediates` for diagnostics. Failed builds retain their files.

A VM build checks available storage before creating its run. It warns below
20 GiB and stops below 10 GiB. Set `FIDONT_WARN_FREE_GIB` and
`FIDONT_MIN_FREE_GIB` to adjust the thresholds. Check the run's
`retention.json` for retired and protected builds, skipped files, errors,
disk usage and remaining space. A cleanup warning does not undo a successful
build or deployment.

After verification and any requested deployment, the builder retains the
current VM set and the newest intact previous set. It rechecks both
architectures, binaries, source archive and disk hashes. Each eligible run
has a `.verified-vm` receipt bound to its output manifest. Before removing
the eight output images and two independent base copies, it records
`.retiring-vm`. A later successful build revalidates the remaining files
before resuming an interrupted retirement. Completed runs have
`.retired-vm`. Sources, binaries, manifests, caches, live state and backups
remain in place. Native-only, binaries-only, failed, diagnostic and unmarked
builds remain outside rotation.

Keep a run indefinitely by creating `KEEP` in its directory before use.
The qualification scripts hold shared locks and register overlays, including
those outside the build tree. For manually managed external overlays, create
`KEEP` before creating or moving the overlay and retain it until all dependent
disks have been removed. The cleaner also looks for QCOW2 references inside
`~/fidont-builds`. Successful physical qualification moves `active-test` to
the test state directory as `restored`. Check recovery before clearing any
leftover active marker. The builder records the deployed run in
`deployed-build.json`. If that identity is unavailable it conservatively
protects matches to the installed ARM64 binary.

Use `--binaries-only` to skip
images or `--native-only` for ARM64 alone. Add `--deploy` before the archive
only to install the ARM64 binaries and restart the local service. The legacy
`build_v027.sh` and `build_touchly2.sh` launchers include that option.
The installed builder comes from [build-touchly2.sh](vm-builder/build-touchly2.sh).

## Rebuilding Images & Bundles from Source

Core CTAP 2.3 authenticator crates (`opensk`, `sk-cbor`, `ml-dsa`, `fn-dsa`) are pulled directly from **[ve7jtb/OpenSK](https://github.com/ve7jtb/OpenSK)** (`develop` branch) via [`pi-runner/Cargo.toml`](./pi-runner/Cargo.toml), keeping `ve7jtb/OpenSK` as the single source of truth.

1. **Compile `fidont-pi`** (Cargo automatically fetches `ve7jtb/OpenSK`):
   ```bash
   cd pi-runner
   cargo build --release --bin fidont-pi --target aarch64-unknown-linux-gnu
   cargo build --release --bin fidont-pi --target x86_64-unknown-linux-gnu
   ```
2. **Build `arm64` and `amd64` VM Disk Images** (on a Debian Trixie host with `mmdebstrap`, `qemu-utils`, and `qemu-user-static`):
   ```bash
   # Use a fresh dedicated attestation store with no PIN or user credentials.
   # Place the host-native fidont-provision-store-linux-<arch> in ./dist.
   sudo ./vm-builder/build-vm-image.sh --arch arm64 --out-dir ./dist --store-bin ./release-store.bin
   sudo ./vm-builder/build-vm-image.sh --arch amd64 --out-dir ./dist --store-bin ./release-store.bin
   ```
3. **Package a release** using Python 3.11+, VMware OVF Tool, `qemu-img` and `mcopy` (mtools). Use the complete
   Touchly2 run's `out/` directory as `dist/`, including the raw disks, binaries
   and `BUILD_PROVENANCE.json`. The standalone image builder in step 2 creates
   development disks without this provenance. To include offline archives,
   build them using the same verified executables before packaging.

   ```bash
   bash pi-runner/package-bundle.sh --prebuilt-dir ./dist ./dist/fidont-pi-bundle.tar.gz
   python3 vm-builder/package-all.py --dist-dir ./dist
   ```

   Keep `PACKAGING_PROVENANCE.json` with the build inputs to rerun
   `--manifest-only`. It records the source disk and output size and SHA-256
   for each conversion. The packager also checks the disk inside each ZIP and
   decompresses QCOW2.XZ to verify its contents. OVA verification relies on
   the recorded OVF Tool conversion. Keep both provenance files in trusted
   storage. The optional `--sign-key` signs the in-toto statement, including
   each artifact's provenance. Distribute only the listed release files and
   generated manifest, SBOM, statement, optional signature and checksums.

   Release builds require hardened FN-DSA arithmetic with self-check enabled.
   Use `--allow-missing-provenance` only for development. It marks the entire
   manifest and each artifact unverified and disables signing. Run
   `python3 vm-builder/test_release.py` for offline packaging tests.

---

## License & Third-Party Notices

- **FIDOn't / OpenSK Runner & Build Tooling**: Licensed under the [Apache License 2.0](./LICENSE).
- **Debian GNU/Linux (`minbase` packages & Linux kernel)**: Respective Debian DFSG open-source licenses.
- **VirtualHere USB Server (`vhusbdarm64` / `vhusbdx86_64`)**: Included in pre-built VM images for single-device evaluation convenience courtesy of VirtualHere Pty. Ltd. (see [virtualhere.com](https://www.virtualhere.com/) for commercial/multi-device licensing; use **Direct USB/IP (`:3240`)** for a 100% open-source transport).

## Regression and device qualification

From the repository root, run the offline suites after fetching the locked dependencies.
The dashboard check uses a temporary browser profile. Set `CHROME` to a Chrome or
Chromium executable if it is outside the standard search paths.

```bash
(cd pi-runner && cargo test --locked --offline --all-targets)
python3 vm-builder/test_release.py
python3 vm-builder/test_recovery.py
python3 vm-builder/test_dashboard.py
bash vm-builder/test_usb.sh
(cd ../OpenSK/libraries/opensk && cargo test --locked --offline --features std)
```

For a completed, trusted Touchly2 build, run
`bash vm-builder/test_images.sh "$HOME/fidont-builds/runs/RUN_ID"` on ARM64 Linux.
The check needs sudo for read-only loop mounts, free space for one decompressed disk,
and a free local port 19089. It checks the binaries and seed files in both images,
then starts the native runner twice on each copied seed, including a second copy of
the same ARM64 seed. Full guest OS boot tests remain separate.

### Dashboard conformance tests

Open [Conformance Tests](vm-builder/qualification/README.md#conformance-tests-in-the-vm-dashboard) on a public v0.2.19 VM to run Rust integrity or regression checks over simulated USB HID and CCID. Choose factory or current configuration. USB sharing pauses while the tests use temporary credentials. Download the report before rebooting. The private image also includes the ECMAScript runner, credential lifecycle and full authenticator suite.

### Negative Tests

Use [Negative Tests](vm-builder/qualification/negative-testing.md) to check client handling of missing GetInfo fields or raw ECDSA assertions. Run automated checks on the VM or start a disposable session for an external HID or CCID client. Disconnect external clients before switching stores.

### Live hardware

On macOS with Python `fido2` installed and the hardware attached, the following
checks use HID ping and GetInfo only. Each requires one matching device.

```bash
python3 vm-builder/test_hardware.py nordic
python3 vm-builder/test_hardware.py touchly2
```

For a dedicated Touchly2 test window, use a trusted completed build and the
matching checkout. Confirm that no user is using the authenticator. This temporarily
disconnects USB and stops the regular service. The test runner uses a fresh store,
interactive presence, composite USB and a loopback-only dashboard. Leave both
ports 19086 free. On the Mac, substitute the actual run directory and SSH identity.

```bash
ssh -o ExitOnForwardFailure=yes -L 127.0.0.1:19086:127.0.0.1:19086 touchly2.local \
  'bash -s -- "$HOME/fidont-builds/runs/RUN_ID"' < vm-builder/qualify-touchly2.sh
```

Build the host verifier before starting the SSH session with
`(cd pi-runner && cargo build --locked --bin verify-fndsa)`. Set
`FIDONT_VERIFIER` to its absolute path when using a custom Cargo target.
Qualification verifies the archive, extracted sources, executables and output
inventory before stopping the regular service. Wait for the ready message.
In a second terminal use the printed source digest and session. Supply the
same SSH destination and key used for the tunnel. The harness restarts only
the temporary qualification unit to check persistence.

```bash
python3 vm-builder/test_hardware.py touchly2 --isolated-source SOURCE_SHA256 --session PRINTED_SESSION --restart-host USER@touchly2.local --identity-file PATH_TO_SSH_KEY
```

This mode creates disposable credentials, approves test prompts through the
temporary API and checks both direct and discoverable assertions over HID and
CCID while active, disabled, re-enabled and deleted. It repeats the disabled
and re-enabled checks after separate service restarts. Use it only with
the qualification service. Create the printed `done` file on Touchly2 to finish
early or wait for the 175-second timeout. Verify the original service is active
and all three checksums match. Finish with the read-only host check below.

```bash
python3 vm-builder/test_hardware.py touchly2 --check-composite
```

For optional recovery, save the output of the read-only command above to
a baseline file **before** qualification. After the original service and
checksums are restored, with Touchly2 idle, run on the Mac as the same SSH user:

```bash
bash vm-builder/recover-touchly2.sh baseline.log PATH_TO_SSH_KEY
```

This checks twice against the saved baseline. On a HID read/write error it
tries one USB controller rebind over SSH to touchly2.local. If the rebind
fails or the HID transport error persists, it attempts one ordered service
and gadget restart. Recovery requires two fresh baseline matches. Logs distinguish a recovery from a clean
pass. This does not turn a failed qualification into a pass or repair
initialization of the temporary service.

If the machine loses power during the test, check
the original service and hashes manually before resuming use.

### VM security refresh (0.2.25+)

Both builders require Trixie linux-image >= 6.12.124-1 and passwd and
login.defs >= 1:4.17.5-0+deb13u1. For a clean refresh use build-vm-image.sh
on both architectures with a validated release seed, then set FIDONT_BASE_DIR
to the directory containing the checked QCOW2 pair and BASE_IMAGES.sha256
when running build-touchly2.sh. The default remains ~/fidont-builds/inputs.
The combined CycloneDX SBOM identifies Debian packages by guest, binary
and source version. Scheduled CI checks the latest release for available
Trixie fixes; package matches require review, not a finding of exploitability.
