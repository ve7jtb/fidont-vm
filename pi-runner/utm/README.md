# FIDOn't CTAP 2.3 — Stripped-Down UTM Virtual Appliance (`arm64`)

A minimal, fast-booting Debian Trixie `minbase` (`aarch64` UEFI + VirtIO + Apple Hypervisor `HVF`) VM appliance for **UTM** on Apple Silicon macOS that runs **FIDOn't** (OpenSK CTAP 2.3 with all 18 post-quantum, composite, and classical algorithms, MTC, `previewSign`, and Enterprise attestation) with built-in Web UI controls for **VirtualHere** and **USB/IP**.

---

## Host Port Mappings (Default Emulated VLAN)

When **`FIDOnt CTAP 2.3`** is running in UTM, the following ports are forwarded automatically on your Mac:

| Service | Host Endpoint (macOS) | Guest Port | Purpose |
| :--- | :--- | ---: | :--- |
| **Web Dashboard & CTAP Console** | `http://127.0.0.1:18080/` | `8080` | Touch/Deny UP, Auto-UP toggle, VirtualHere & USB/IP controls, State Inspector, Live CBOR Console |
| **VirtualHere USB Server** | `127.0.0.1:7575` | `7575` | Export `Wasefire FIDOnt (fidont-utm)` (`18d1:0239`) to macOS/Windows/Linux VirtualHere Client |
| **Direct USB/IP Server** | `127.0.0.1:3240` | `3240` | Raw Linux/Windows USB/IP (`usbip list -r 127.0.0.1` / `usbip attach -r 127.0.0.1 -d usbip-vudc.0`) |

- **VM Console Login:** `root` / `fidont`

---

## Connecting via VirtualHere on macOS

1. Start **`FIDOnt CTAP 2.3`** in UTM.
2. Open `http://127.0.0.1:18080/` in your browser to view live status and controls (defaults to **VirtualHere (`:7575`)** mode using kernel `dummy_hcd`).
3. In **VirtualHere Client** on macOS:
   - Right-click **USB Servers** → **Specify USB Server...** → **Add** → enter `127.0.0.1:7575` *(or `127.0.0.1`)*, or run:
     ```bash
     /Applications/VirtualHereUniversal.app/Contents/MacOS/VirtualHereUniversal -t "MANUAL HUB ADD,127.0.0.1:7575"
     /Applications/VirtualHereUniversal.app/Contents/MacOS/VirtualHereUniversal -t "LIST"
     ```
   - Right-click **`Wasefire FIDOnt (fidont-utm)`** and select **Use this Device**.
   - *(Note: VirtualHere's free 1-device unlicensed mode only allows `Use this Device` on TCP port `7575` or `17570`. If host port `7575` is already in use, forward host port `17570 -> 7575` instead.)*

---

## Switching to Direct USB/IP Mode (`:3240`)

1. Open `http://127.0.0.1:18080/` and click **`Direct USB/IP (:3240)`** under **VirtualHere & USB/IP Transport Controls** (or `POST http://127.0.0.1:18080/api/usb-mode?mode=usbip`).
2. From any Linux host (or remote client reaching your Mac's port `3240`):
   ```bash
   usbip list -r <host-ip>
   sudo modprobe vhci-hcd
   sudo usbip attach -r <host-ip> -d usbip-vudc.0
   ```

---

## Rebuilding the Image or Re-creating the UTM VM

- **Rebuild the `qcow2` disk image** (on any `aarch64` Debian/Pi host):
  ```bash
  # From the fidont-vm checkout with current runner and helpers in dist
  sudo vm-builder/build-vm-image.sh --arch arm64 --out-dir "$HOME/fidont-builds/dist" \
    --store-bin "$HOME/fidont-builds/inputs/release-store.bin"
  ```
- **Register & export `.utm` bundle on macOS:**
  ```bash
  python3 ./create-utm-vm.py \
    --qcow2 "/Users/jbradley/AntiGravity project/fidont-ctap23-arm64.qcow2" \
    --export "/Users/jbradley/AntiGravity project/FIDOnt-UTM.utm" \
    --start
  ```
