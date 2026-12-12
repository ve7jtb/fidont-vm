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

Scriptable REST endpoints:
- `GET /api/status`
- `POST /api/touch`
- `POST /api/deny`
- `POST /api/mode?up=auto` or `POST /api/mode?up=interactive`
- `POST /api/power-cycle`

---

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
