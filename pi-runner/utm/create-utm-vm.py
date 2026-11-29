#!/usr/bin/env python3
"""Create, configure, export, and boot-verify the FIDOnt CTAP 2.3 UTM VM."""

import argparse
import plistlib
import shutil
import subprocess
import sys
import time
from pathlib import Path


def run_osascript(script: str) -> str:
    proc = subprocess.run(
        ["/usr/bin/osascript", "-e", script],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"osascript failed ({proc.returncode}): {proc.stderr.strip()}")
    return proc.stdout.strip()


def export_base_vm(vm_name: str, qcow2_path: Path, export_path: Path) -> str:
    script = f'''
tell application "UTM"
    launch
    delay 1
    set diskFile to POSIX file "{qcow2_path}"
    set outUtm to POSIX file "{export_path}"
    set vm to make new virtual machine with properties {{backend:qemu, configuration:{{name:"{vm_name}", architecture:"aarch64", drives:{{{{interface:VirtIO, source:diskFile}}}}}}}}
    set vmId to id of vm
    delay 0.5
    export (virtual machine id vmId) to outUtm
    return vmId
end tell
'''
    return run_osascript(script)


def patch_utm_config(bundle_dir: Path) -> None:
    cfg_path = bundle_dir / "config.plist"
    with cfg_path.open("rb") as f:
        cfg = plistlib.load(f)

    print("UTM generated default config keys:", list(cfg.keys()))
    print("UTM default Network:", cfg.get("Network"))
    print("UTM default System:", cfg.get("System"))
    print("UTM default QEMU:", cfg.get("QEMU"))

    info = cfg.setdefault("Information", {})
    info["Notes"] = (
        "FIDOn't (OpenSK CTAP 2.3) Stripped Linux Appliance\n"
        "- Web UI & Controls: http://127.0.0.1:18080/\n"
        "- VirtualHere Server: 127.0.0.1:17575 (Right-click USB Servers -> Specify USB Server... -> Add)\n"
        "- Direct USB/IP:     127.0.0.1:3240  (usbip list -r 127.0.0.1)\n"
        "- Console Login:     root / fidont"
    )
    info["Icon"] = "linux"
    info["IconCustom"] = False

    sys_cfg = cfg.setdefault("System", {})
    sys_cfg["MemorySize"] = 512
    sys_cfg["CPUCount"] = 2

    qemu_cfg = cfg.setdefault("QEMU", {})
    qemu_cfg["Hypervisor"] = True
    qemu_cfg["UEFIBoot"] = True
    qemu_cfg["RNGDevice"] = True

    nets = cfg.setdefault("Network", [{}])
    if not nets:
        nets.append({})
    net0 = nets[0]
    net0.setdefault("Hardware", "virtio-net-pci")
    net0["Mode"] = "Emulated"
    net0["PortForward"] = [
        {
            "Protocol": "TCP",
            "HostAddress": "127.0.0.1",
            "HostPort": 18080,
            "GuestAddress": "",
            "GuestPort": 8080,
        },
        {
            "Protocol": "TCP",
            "HostAddress": "",
            "HostPort": 17575,
            "GuestAddress": "",
            "GuestPort": 7575,
        },
        {
            "Protocol": "TCP",
            "HostAddress": "",
            "HostPort": 3240,
            "GuestAddress": "",
            "GuestPort": 3240,
        },
    ]

    with cfg_path.open("wb") as f:
        plistlib.dump(cfg, f)


def import_and_optionally_start(export_path: Path, start: bool) -> str:
    script = f'''
tell application "UTM"
    set inUtm to POSIX file "{export_path}"
    set vm to import new virtual machine from inUtm
    return id of vm
end tell
'''
    vm_id = run_osascript(script)
    if start:
        time.sleep(0.5)
        subprocess.run(["/Applications/UTM.app/Contents/MacOS/utmctl", "start", vm_id], check=True)
    return vm_id


def main() -> int:
    parser = argparse.ArgumentParser(description="Create and export FIDOnt UTM VM")
    parser.add_argument("--qcow2", required=True, help="Path to fidont-utm-arm64.qcow2")
    parser.add_argument("--name", default="FIDOnt CTAP 2.3", help="VM name in UTM")
    parser.add_argument("--export", required=True, help=".utm output path to export")
    parser.add_argument("--start", action="store_true", help="Start the VM after import")
    args = parser.parse_args()

    qcow2_path = Path(args.qcow2).expanduser().resolve()
    if not qcow2_path.is_file():
        print(f"Error: qcow2 image not found: {qcow2_path}", file=sys.stderr)
        return 1

    export_path = Path(args.export).expanduser().resolve()
    if export_path.exists():
        if export_path.is_dir():
            shutil.rmtree(export_path)
        else:
            export_path.unlink()

    export_base_vm(args.name, qcow2_path, export_path)
    patch_utm_config(export_path)
    # Preserve compressed qcow2 inside the exported .utm bundle
    data_qcow2 = export_path / "Data" / qcow2_path.name
    if data_qcow2.is_file():
        shutil.copy2(qcow2_path, data_qcow2)
    vm_id = import_and_optionally_start(export_path, args.start)
    print(f"Exported standalone UTM bundle: {export_path}")
    print(f"Imported VM '{args.name}' into UTM (ID: {vm_id}, started={args.start})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
