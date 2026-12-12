#!/usr/bin/env python3
"""Package FIDOn't CTAP 2.3 disk images into UTM, VMware (.vmwarevm), OVA, and SHA256SUMS."""

import argparse
import hashlib
import plistlib
import shutil
import subprocess
import uuid
import zipfile
from pathlib import Path

UTM_QEMU_RES = Path("/Applications/UTM.app/Contents/Resources/qemu")
VMWARE_TEMPLATE = Path("/Applications/VMware Fusion.app/Contents/Resources/template.vmx")
OVFTOOL = Path("/Applications/VMware Fusion.app/Contents/Library/VMware OVF Tool/ovftool")


def zip_directory(src_dir: Path, out_zip: Path) -> None:
    if out_zip.exists():
        out_zip.unlink()
    parent = src_dir.parent
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for item in sorted(src_dir.rglob("*")):
            rel = item.relative_to(parent)
            if item.is_dir():
                zf.writestr(f"{rel}/", "")
            else:
                zf.write(item, str(rel))


def build_utm_bundle(dist_dir: Path, arch: str) -> Path:
    qcow2 = dist_dir / f"fidont-ctap23-{arch}.qcow2"
    utm_dir = dist_dir / f"FIDOnt-CTAP23-{arch}.utm"
    if utm_dir.exists():
        shutil.rmtree(utm_dir)
    data_dir = utm_dir / "Data"
    data_dir.mkdir(parents=True, exist_ok=True)

    shutil.copy2(qcow2, data_dir / qcow2.name)
    vars_src = UTM_QEMU_RES / ("edk2-arm-vars.fd" if arch == "arm64" else "edk2-i386-vars.fd")
    if vars_src.is_file():
        shutil.copy2(vars_src, data_dir / "efi_vars.fd")

    qemu_arch = "aarch64" if arch == "arm64" else "x86_64"
    qemu_target = "virt" if arch == "arm64" else "q35"
    vm_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"fidont-ctap23-utm-{arch}")).upper()
    disk_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"fidont-ctap23-disk-{arch}")).upper()

    cfg = {
        "Backend": "QEMU",
        "ConfigurationVersion": 4,
        "Display": [
            {
                "DownscalingFilter": "Linear",
                "DynamicResolution": True,
                "Hardware": "virtio-gpu-pci",
                "NativeResolution": False,
                "UpscalingFilter": "Nearest",
            }
        ],
        "Drive": [
            {
                "Identifier": disk_uuid,
                "ImageName": qcow2.name,
                "ImageType": "Disk",
                "Interface": "VirtIO",
                "InterfaceVersion": 1,
                "ReadOnly": False,
            }
        ],
        "Information": {
            "Icon": "linux",
            "IconCustom": False,
            "Name": f"FIDOnt CTAP 2.3 ({arch})",
            "Notes": (
                f"FIDOn't (OpenSK CTAP 2.3) Appliance [{arch}]\n"
                "- Web UI:      http://127.0.0.1:18080/\n"
                "- VirtualHere: 127.0.0.1:7575 (Must add manually in VirtualHere Client: Right-click USB Servers -> Specify USB Server... -> Add -> 127.0.0.1:7575)\n"
                "- USB/IP:      127.0.0.1:3240\n"
                "- Login:       root / fidont"
            ),
            "UUID": vm_uuid,
        },
        "Input": {
            "MaximumUsbShare": 3,
            "UsbBusSupport": "3.0",
            "UsbSharing": False,
        },
        "Network": [
            {
                "Hardware": "virtio-net-pci",
                "IsolateFromHost": False,
                "MacAddress": "52:54:00:F1:D0:23" if arch == "arm64" else "52:54:00:F1:D0:64",
                "Mode": "Emulated",
                "PortForward": [
                    {"Protocol": "TCP", "HostAddress": "127.0.0.1", "HostPort": 18080, "GuestAddress": "", "GuestPort": 8080},
                    {"Protocol": "TCP", "HostAddress": "", "HostPort": 7575, "GuestAddress": "", "GuestPort": 7575},
                    {"Protocol": "TCP", "HostAddress": "", "HostPort": 3240, "GuestAddress": "", "GuestPort": 3240},
                ],
            }
        ],
        "QEMU": {
            "AdditionalArguments": [],
            "BalloonDevice": False,
            "DebugLog": False,
            "Hypervisor": arch == "arm64",
            "PS2Controller": arch != "arm64",
            "RNGDevice": True,
            "RTCLocalTime": False,
            "TPMDevice": False,
            "TSO": False,
            "UEFIBoot": True,
        },
        "Serial": [{"Mode": "Ptty", "Target": "Auto"}],
        "Sharing": {"ClipboardSharing": True, "DirectoryShareMode": "WebDAV", "DirectoryShareReadOnly": False},
        "Sound": [],
        "System": {
            "Architecture": qemu_arch,
            "CPU": "default",
            "CPUCount": 2,
            "CPUFlagsAdd": [],
            "CPUFlagsRemove": [],
            "ForceMulticore": False,
            "JITCacheSize": 0,
            "MemorySize": 512,
            "Target": qemu_target,
        },
    }
    with (utm_dir / "config.plist").open("wb") as f:
        plistlib.dump(cfg, f)

    out_zip = dist_dir / f"FIDOnt-CTAP23-{arch}.utm.zip"
    zip_directory(utm_dir, out_zip)
    return out_zip


def build_vmware_and_ova(dist_dir: Path, arch: str) -> tuple[Path, Path]:
    vmdk = dist_dir / f"fidont-ctap23-{arch}.vmdk"
    vm_dir = dist_dir / f"FIDOnt-CTAP23-{arch}.vmwarevm"
    if vm_dir.exists():
        shutil.rmtree(vm_dir)
    vm_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(vmdk, vm_dir / vmdk.name)

    kv: dict[str, str] = {}
    if VMWARE_TEMPLATE.is_file():
        for raw in VMWARE_TEMPLATE.read_text(encoding="utf-8").splitlines():
            if "=" in raw:
                k, v = raw.split("=", 1)
                kv[k.strip()] = v.strip().strip('"')

    kv.pop("scsi0.present", None)
    if arch == "arm64":
        kv.pop("hpet0.present", None)

    kv.update(
        {
            "virtualHW.version": "20",
            "guestOS": "arm-debian12-64" if arch == "arm64" else "debian12-64",
            "displayName": f"FIDOnt CTAP 2.3 ({arch})",
            "firmware": "efi",
            "memsize": "512",
            "numvcpus": "2",
            "nvme0.present": "TRUE",
            "nvme0:0.present": "TRUE",
            "nvme0:0.fileName": vmdk.name,
            "ethernet0.present": "TRUE",
            "ethernet0.connectionType": "nat",
            "ethernet0.virtualDev": "vmxnet3",
            "ethernet0.addressType": "generated",
            "usb.present": "TRUE",
            "usb_xhci.present": "TRUE",
            "mks.enable3d": "FALSE",
        }
    )

    vmx_path = vm_dir / f"FIDOnt-CTAP23-{arch}.vmx"
    lines = [f'{k} = "{v}"' for k, v in kv.items()]
    vmx_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    vmx_path.chmod(0o755)

    out_vm_zip = dist_dir / f"FIDOnt-CTAP23-{arch}.vmwarevm.zip"
    zip_directory(vm_dir, out_vm_zip)

    out_ova = dist_dir / f"FIDOnt-CTAP23-{arch}.ova"
    if out_ova.exists():
        out_ova.unlink()
    if OVFTOOL.is_file():
        subprocess.run([str(OVFTOOL), "--overwrite", "--quiet", str(vmx_path), str(out_ova)], check=True)
    return out_vm_zip, out_ova


def write_checksums(dist_dir: Path, files: list[Path]) -> Path:
    sums_path = dist_dir / "SHA256SUMS.txt"
    rows = []
    for f in files:
        if not f.is_file():
            continue
        h = hashlib.sha256()
        with f.open("rb") as fp:
            while chunk := fp.read(4 * 1024 * 1024):
                h.update(chunk)
        rows.append(f"{h.hexdigest()}  {f.name}")
    sums_path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    return sums_path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dist-dir", required=True)
    args = ap.parse_args()
    dist_dir = Path(args.dist_dir).expanduser().resolve()

    release_files: list[Path] = []
    for arch in ("arm64", "amd64"):
        print(f"==> Packaging {arch} UTM bundle...")
        utm_zip = build_utm_bundle(dist_dir, arch)
        print(f"==> Packaging {arch} VMware (.vmwarevm.zip) + OVA...")
        vmw_zip, ova = build_vmware_and_ova(dist_dir, arch)
        qcow2_xz = dist_dir / f"FIDOnt-CTAP23-{arch}.qcow2.xz"
        release_files.extend([utm_zip, vmw_zip, ova, qcow2_xz])

    for extra_name in ("fidont-pi-bundle.tar.gz", "fidont-tools.tar.gz"):
        extra_src = Path("/Users/jbradley/AntiGravity project") / extra_name
        if extra_src.is_file():
            dst_extra = dist_dir / extra_src.name
            shutil.copy2(extra_src, dst_extra)
            release_files.append(dst_extra)
        elif (dist_dir / extra_name).is_file():
            release_files.append(dist_dir / extra_name)

    mds_file = Path(__file__).resolve().parent.parent / "metadata" / "fidont_mds3_metadata.json"
    if mds_file.is_file():
        dst_mds = dist_dir / mds_file.name
        shutil.copy2(mds_file, dst_mds)
        release_files.append(dst_mds)

    sums = write_checksums(dist_dir, release_files)
    print(sums.read_text(encoding="utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
