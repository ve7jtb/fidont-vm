#!/usr/bin/env python3
"""Package FIDOn't CTAP 2.3 disk images into UTM, VMware (.vmwarevm), OVA, and SHA256SUMS."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import lzma
import plistlib
import re
import sys
import shutil
import subprocess
import tarfile
import tempfile
import xml.etree.ElementTree as ET
import tomllib
import uuid
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "pi-runner" / "scripts"))
from release_provenance import (
    verify_builder_inputs, builder_digest, builder_inventory_digest, management_files, source_files, source_digest, dirty_tree, inventory_digest, TARGETS, check_record, check_sources, extract_binary_build_identity,
    file_record, verify_binary, verify_identity, vendor_digest, locked_vendor_digest, verify_helper,
)

ARM_GUEST = "arm-debian12-64"
ARM_OVF = ARM_GUEST + "Guest"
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
            "guestOS": ARM_GUEST if arch == "arm64" else "debian12-64",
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
    if not OVFTOOL.is_file():
        raise RuntimeError("OVF Tool is required to create the OVA")
    if arch == "arm64":
        with tempfile.TemporaryDirectory(dir=dist_dir) as tmp:
            stage = Path(tmp)
            descriptor = stage / out_ova.with_suffix(".ovf").name
            subprocess.run([str(OVFTOOL), "--quiet", str(vmx_path), str(descriptor)], check=True)
            candidate = stage / out_ova.name
            package_arm_ova(descriptor, candidate)
            # Exercise the installed importer before issuing a packaging receipt.
            import_arm_ova(candidate, stage / "check")
            candidate.replace(out_ova)
    else:
        subprocess.run([str(OVFTOOL), "--overwrite", "--quiet", str(vmx_path), str(out_ova)], check=True)
    return out_vm_zip, out_ova


def package_arm_ova(descriptor: Path, ova: Path) -> None:
    # Fusion 26 exports the correct ARM VMX as the architecture-neutral otherGuest.
    xml = descriptor.read_bytes()
    old = b'vmw:osType="otherGuest"'
    if xml.count(old) == 1:
        xml = xml.replace(old, f'vmw:osType="{ARM_OVF}"'.encode())
    check_arm_descriptor(xml)
    descriptor.write_bytes(xml)
    disk = descriptor.with_name(descriptor.stem + "-disk1.vmdk")
    manifest = descriptor.with_suffix(".mf")
    manifest.write_text("".join(
        f"SHA256({path.name})= {sha256_file(path)}\n" for path in (descriptor, disk)
    ))
    with tarfile.open(ova, "x", format=tarfile.USTAR_FORMAT) as archive:
        for path in (descriptor, manifest, disk):
            archive.add(path, arcname=path.name)


def check_arm_descriptor(xml: bytes) -> None:
    ns = "{http://schemas.dmtf.org/ovf/envelope/1}"
    vm, = ET.fromstring(xml).findall(ns + "VirtualSystem")
    guest, = vm.findall(ns + "OperatingSystemSection")
    if (vm.findtext(ns + "Name") != "FIDOnt CTAP 2.3 (arm64)"
            or guest.get("{http://www.vmware.com/schema/ovf}osType") != ARM_OVF):
        raise RuntimeError("Expected an explicit FIDOnt ARM64 OVA descriptor")


def parse_vmx(text: str, name: str) -> dict[str, str]:
    fields = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        key = key.strip().lower()
        if not sep or key in fields:
            raise RuntimeError(f"Invalid VMX field in {name}")
        fields[key] = value.strip().strip('"')
    return fields


def import_arm_ova(ova: Path, destination: Path) -> Path:
    """Import a trusted FIDOnt ARM64 release into a new directory, without starting it."""
    with tarfile.open(ova, "r:") as archive:
        first = archive.next()
        if not first or not first.isfile() or not first.name.endswith(".ovf") or first.size > 1024**2:
            raise RuntimeError("Missing ARM64 OVF descriptor")
        check_arm_descriptor(archive.extractfile(first).read())
    name = "FIDOnt-CTAP23-arm64"
    destination.mkdir()
    bundle = destination / (name + ".vmwarevm")
    bundle.mkdir()
    subprocess.run([str(OVFTOOL), "--quiet", str(ova), str(bundle / (name + ".vmx"))], check=True)
    vmx = bundle / (name + ".vmx")
    text = vmx.read_text()
    # OVF Tool 5.0 drops the ARM type on import too. Never coerce an explicit x86 guest.
    fields = parse_vmx(text, vmx.name)
    disk = name + "-disk1.vmdk"
    if (fields.get("guestos") not in ("other", ARM_GUEST) or fields.get("firmware") != "efi"
            or fields.get("nvme0:0.filename") != disk or not (vmx.parent / disk).is_file()):
        raise RuntimeError("Unexpected ARM64 VMware import configuration")
    if fields["guestos"] == "other":
        text, count = re.subn(r'(?im)^guestos[ \t]*=[ \t]*"other"[ \t]*$',
                              f'guestos = "{ARM_GUEST}"', text)
        if count != 1:
            raise RuntimeError("Cannot restore ARM64 VMware guest type")
        vmx.write_text(text)
    if parse_vmx(vmx.read_text(), vmx.name)["guestos"] != ARM_GUEST:
        raise RuntimeError("Fusion import lost the ARM64 guest type")
    return vmx


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fp:
        while chunk := fp.read(4 * 1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def run_capture(cmd: list[str], cwd: Path) -> str:
    res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if res.returncode != 0:
        return ""
    return res.stdout.strip()


def run_cargo_audit(lockfile: Path, skip_audit: bool) -> dict:
    if skip_audit:
        return {"status": "skipped", "vulnerabilities": []}
    if not shutil.which("cargo-audit"):
        raise RuntimeError(
            "cargo-audit is required for release packaging (install via 'cargo install cargo-audit', or pass --skip-audit)."
        )
    res = subprocess.run(
        ["cargo", "audit", "--file", str(lockfile), "--json"],
        capture_output=True,
        text=True,
    )
    if res.returncode:
        raise RuntimeError(f"cargo audit failed ({res.returncode}): {res.stderr.strip() or res.stdout[:512]}")
    try:
        payload = json.loads(res.stdout)
        db = payload["database"]
        count = db["advisory-count"]
        vulns = payload["vulnerabilities"]
        if (type(count) is not int or count <= 0 or vulns["found"] is not False
                or type(vulns["count"]) is not int or vulns["count"] != 0 or vulns["list"] != []):
            raise ValueError("inconsistent database or vulnerability result")
    except (ValueError, KeyError, TypeError) as exc:
        raise RuntimeError("Invalid or non-clean cargo audit report") from exc
    return {
        "status": "passed",
        "database_commit": db.get("last-commit") or db.get("commit"),
        "advisory_count": count,
        "report_sha256": hashlib.sha256(res.stdout.encode()).hexdigest(),
        "vulnerabilities": [],
    }


def infer_target_arch(filename: str) -> str:
    lower = filename.lower()
    if "arm64" in lower or "aarch64" in lower or "fidont-pi-bundle" in lower:
        return "arm64"
    if "amd64" in lower or "x86_64" in lower:
        return "amd64"
    return "multi"


def verify_tarball_provenance(
    tar_path: Path,
    expected_version: str,
    expected_commit: str,
    expected_opensk_rev: str,
    expected_toolchain: str,
    expected_lock_sha256: str,
    source_sha256: str,
    builder_sha256: str,
    source_dirty: bool,
    vendor_sha256: str,
    allow_missing_provenance: bool = False,
) -> dict:
    expected = dict(builder_sha256=builder_sha256, vendor_sha256=vendor_sha256, fidont_vm_version=expected_version, fidont_vm_commit=expected_commit,
                    opensk_commit=expected_opensk_rev, rust_toolchain=expected_toolchain,
                    cargo_lock_sha256=expected_lock_sha256, source_sha256=source_sha256, source_dirty=source_dirty)
    root = tar_path.name.removesuffix(".tar.gz")
    with tarfile.open(tar_path, "r:gz") as tf:
        members = {}
        for m in tf:
            if m.isdir():
                continue
            name = m.name.removeprefix("./")
            if not name.startswith(root + "/") or not m.isfile() or ".." in Path(name).parts:
                raise RuntimeError(f"Unexpected archive entry {name}")
            key = name[len(root)+1:]
            if key in members or Path(key).as_posix() != key:
                raise RuntimeError(f"Duplicate or ambiguous archive entry {name}")
            members[key] = m
        prov = members.pop("BUILD_PROVENANCE.json", None)
        if prov is None:
            if allow_missing_provenance:
                return {}
            raise RuntimeError(f"{root}: missing BUILD_PROVENANCE.json")
        data = json.load(tf.extractfile(prov))
        check_sources(data, expected)
        expected_arch = "aarch64" if root == "fidont-pi-bundle" else "multi"
        if data.get("target_arch") != expected_arch or data.get("bundle_kind") not in ("source", "release"):
            raise RuntimeError(f"{root}: invalid bundle kind or target")
        inventory = data.get("artifacts", {})
        if not members or not isinstance(inventory, dict) or set(members) != set(inventory):
            raise RuntimeError(f"{root}: incomplete archive inventory")
        required_files = management_files(Path(__file__).resolve().parents[1], expected_opensk_rev,
                                          root == "fidont-pi-bundle")
        if missing := required_files.keys() - members.keys():
            raise RuntimeError(f"Incomplete management files: {sorted(missing)}")
        for name, content in required_files.items():
            check_record(name, inventory[name], {"size_bytes": len(content), "sha256": hashlib.sha256(content).hexdigest()})
        for name in ("bin/fidont-vm", "tools/gen_key_materials.sh", "install-pi5.sh"):
            if name in required_files and not members[name].mode & 0o111:
                raise RuntimeError(f"Missing executable mode: {name}")
        if any(n.startswith(("tools/", "metadata/")) and n not in required_files for n in members):
            raise RuntimeError("Unexpected management file")
        # Read in archive order. Seeking backwards repeatedly in a vendored gzip is expensive.
        allowed = {"bin/fidont-vm"}
        if data["bundle_kind"] == "release":
            allowed.update(f"bin/fidont-provision-store-linux-{arch}" for arch in TARGETS)
            if root == "fidont-pi-bundle":
                allowed.add("bin/fidont-pi")
        permitted = set(required_files) | allowed
        if root == "fidont-pi-bundle":
            permitted.update(source_files(Path(__file__).resolve().parents[1]))
            permitted.add("pi-runner/.cargo/config.toml")
            permitted.update(n for n in members if n.startswith("pi-runner/vendor/"))
        if extra := members.keys() - permitted:
            raise RuntimeError(f"Unexpected bundle files: {sorted(extra)}")
        for name in allowed & members.keys():
            if not members[name].mode & 0o100:
                raise RuntimeError(f"Missing executable mode: {name}")
        if any(k.startswith(("bin/", "pi-runner/bin/")) and k not in allowed for k in members):
            raise RuntimeError("Unexpected bundled executable")
        contents = {}
        for name, member in members.items():
            with tf.extractfile(member) as stream:
                if name.startswith("bin/fidont-provision-store-linux-") or name in ("pi-runner/Cargo.toml", "pi-runner/rust-toolchain.toml", "bin/fidont-pi"):
                    contents[name] = stream.read()
                    digest = hashlib.sha256(contents[name]).hexdigest()
                else:
                    digest = hashlib.file_digest(stream, "sha256").hexdigest()
            check_record(name, inventory[name], {"size_bytes": member.size, "sha256": digest})
        if root == "fidont-pi-bundle":
            required = {"pi-runner/Cargo.toml", "pi-runner/rust-toolchain.toml", "pi-runner/Cargo.lock"}
            if not required <= members.keys():
                raise RuntimeError("Incomplete Pi source bundle")
            if vendor_digest(inventory) != vendor_sha256:
                raise RuntimeError("Archive offline dependencies differ from locked inputs")
            if builder_inventory_digest(inventory) != builder_sha256:
                raise RuntimeError("Archive builders differ from checkout")
            if inventory_digest(inventory) != source_sha256:
                raise RuntimeError("Archive runner sources differ from checkout")
            cargo = tomllib.loads(contents["pi-runner/Cargo.toml"].decode())
            tool = tomllib.loads(contents["pi-runner/rust-toolchain.toml"].decode())
            if (cargo["package"]["version"] != expected_version
                    or cargo["dependencies"]["opensk"]["rev"] != expected_opensk_rev
                    or tool["toolchain"]["channel"] != expected_toolchain
                    or inventory["pi-runner/Cargo.lock"]["sha256"] != expected_lock_sha256):
                raise RuntimeError("Embedded Pi Cargo inputs do not match release")
            if data.get("bundle_kind") == "release" and "bin/fidont-pi" not in members:
                raise RuntimeError("Release Pi bundle missing bin/fidont-pi")
        if data.get("bundle_kind") == "release":
            for arch in TARGETS:
                if f"bin/fidont-provision-store-linux-{arch}" not in members:
                    raise RuntimeError(f"Missing {arch} provisioning executable")
                verify_helper(contents[f"bin/fidont-provision-store-linux-{arch}"], expected, arch)
        if "bin/fidont-pi" in members:
            ident = extract_binary_build_identity(contents["bin/fidont-pi"])
            verify_identity("bin/fidont-pi", ident, expected, "arm64")
            if (data.get("application") != ident or data.get("prebuilt_binaries_verified") is not True
                    or data.get("fidont_pi_arm64_sha256") != inventory["bin/fidont-pi"]["sha256"]):
                raise RuntimeError("Missing or inconsistent embedded fidont-pi identity/digest")
        return data


def vm_sources(arch):
    disk = f"fidont-ctap23-{arch}"
    prefix = f"FIDOnt-CTAP23-{arch}"
    return {
        prefix + ".utm.zip": disk + ".qcow2",
        prefix + ".vmwarevm.zip": disk + ".vmdk",
        prefix + ".ova": disk + ".vmdk",
        prefix + ".qcow2.xz": disk + ".qcow2",
    }


VM_SOURCES = {name: src for arch in TARGETS for name, src in vm_sources(arch).items()}
BINARIES = {name for arch in TARGETS for name in (f"fidont-pi-{arch}", f"fidont-provision-store-linux-{arch}")}
BUNDLES = {"fidont-pi-bundle.tar.gz", "fidont-tools.tar.gz"}
METADATA = "fidont_mds3_metadata.json"
RECEIPT = "PACKAGING_PROVENANCE.json"


def verify_builder(dist_dir, expected, names):
    prov = json.loads((dist_dir / "BUILD_PROVENANCE.json").read_text())
    check_sources(prov, expected)
    inventory = prov.get("artifacts")
    if not isinstance(inventory, dict) or not inventory:
        raise RuntimeError("Missing or empty builder inventory")
    verify_builder_inputs(prov)
    archive = dist_dir / "source.tar.gz"
    if archive.exists() and file_record(archive)["sha256"] != prov["source_archive_sha256"]:
        raise RuntimeError("Source archive fingerprint mismatch")
    for name, record in inventory.items():
        if Path(name).name != name or not name:
            raise RuntimeError(f"Invalid builder artifact name: {name}")
        check_record(name, record, file_record(dist_dir / name))
    required = set(names) & BINARIES
    for arch in TARGETS:
        outputs = set(vm_sources(arch).values()) | {
            f"fidont-ctap23-{arch}-stream.vmdk", f"FIDOnt-CTAP23-{arch}.qcow2.xz",
            f"fidont-pi-{arch}", f"fidont-provision-store-linux-{arch}",
        }
        required.update(n for n in outputs if (dist_dir / n).exists())
    for arch in TARGETS:
        images = vm_sources(arch)
        if names & images.keys() or images.keys() & inventory.keys() or set(images.values()) & inventory.keys():
            base = prov.get("base_images", {}).get(arch, {})
            if not base:
                raise RuntimeError(f"Missing verified {arch} base image digest")
            required.update(images.values())
            required.update((f"fidont-ctap23-{arch}-stream.vmdk", f"FIDOnt-CTAP23-{arch}.qcow2.xz"))
        if names & images.keys() or f"fidont-pi-{arch}" in required or f"fidont-provision-store-linux-{arch}" in required:
            binary = f"fidont-pi-{arch}"
            required.update((binary, f"fidont-provision-store-linux-{arch}"))
            identity = verify_binary(dist_dir / binary, expected, arch)
            helper = dist_dir / f"fidont-provision-store-linux-{arch}"
            if prov.get("helpers", {}).get(arch) != verify_helper(helper.read_bytes(), expected, arch):
                raise RuntimeError(f"Missing {arch} provisioning receipt")
            if prov.get("applications", {}).get(arch) != identity:
                raise RuntimeError(f"Missing or inconsistent {arch} application identity")
    if missing := required - inventory.keys():
        raise RuntimeError(f"Missing builder records: {sorted(missing)}")
    return prov


def verify_ova_disk(source, disk, capacity, arch):
    for path in (source, disk):
        info = json.loads(subprocess.check_output(
            ["qemu-img", "info", "--output=json", "-f", "vmdk", str(path)]))
        if info["virtual-size"] != capacity or "backing-filename" in info:
            raise RuntimeError("Unexpected OVA disk capacity or backing image")
        if path == disk and info["format-specific"]["data"]["create-type"] != "streamOptimized":
            raise RuntimeError("Expected streamOptimized OVA disk")
    subprocess.run(["qemu-img", "compare", "-q", "-f", "vmdk", "-F", "vmdk",
                    str(source), str(disk)], check=True)
    # build-vm-image.sh places a 128 MiB EFI partition at offset 1 MiB.
    # Verify the actual loader independently of the guest type.
    esp = disk.with_suffix(".esp")
    loader = disk.with_suffix(".efi")
    boot, machine = {"arm64": ("BOOTAA64", 0xaa64), "amd64": ("BOOTX64", 0x8664)}[arch]
    subprocess.run(["qemu-img", "dd", "-f", "vmdk", "-O", "raw", f"if={disk}",
                    f"of={esp}", "bs=1048576", "skip=1", "count=129"], check=True)
    subprocess.run(["mcopy", "-i", str(esp), f"::/EFI/BOOT/{boot}.EFI", str(loader)], check=True)
    data = loader.read_bytes()
    offset = int.from_bytes(data[60:64], "little")
    if data[:2] != b"MZ" or data[offset:offset+6] != b"PE\0\0" + machine.to_bytes(2, "little"):
        raise RuntimeError(f"Invalid {arch} EFI loader")


def verify_ova(ova, source, arch):
    ns = {"o": "http://schemas.dmtf.org/ovf/envelope/1",
          "r": "http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ResourceAllocationSettingData"}
    attr = "{" + ns["o"] + "}"
    descriptor = ova.stem + ".ovf"
    manifest = ova.stem + ".mf"
    member = ova.stem + "-disk1.vmdk"
    with tarfile.open(ova, "r:") as archive, tempfile.TemporaryDirectory() as tmp:
        entries = archive.getmembers()
        if (len(entries) != 3 or entries[0].name != descriptor
                or {m.name for m in entries} != {descriptor, manifest, member}
                or not all(m.isfile() for m in entries)
                or entries[0].size > 1024**2 or archive.getmember(manifest).size > 4096):
            raise RuntimeError("Unexpected OVA contents")
        xml = archive.extractfile(descriptor).read()
        root = ET.fromstring(xml)
        file, = root.findall("o:References/o:File", ns)
        disk, = root.findall("o:DiskSection/o:Disk", ns)
        vm, = root.findall("o:VirtualSystem", ns)
        guest, = vm.findall("o:OperatingSystemSection", ns)
        host, = vm.findall("o:VirtualHardwareSection/o:Item[r:ResourceType='17']/r:HostResource", ns)
        types = {"arm64": {ARM_OVF}, "amd64": {"debian12_64Guest"}}
        if (root.tag != attr + "Envelope" or vm.findtext("o:Name", namespaces=ns) != f"FIDOnt CTAP 2.3 ({arch})"
                or guest.get("{http://www.vmware.com/schema/ovf}osType") not in types[arch]
                or file.get(attr + "href") != member
                or file.get(attr + "size") != str(archive.getmember(member).size)
                or not file.get(attr + "id") or disk.get(attr + "fileRef") != file.get(attr + "id")
                or not disk.get(attr + "diskId") or host.text != "ovf:/disk/" + disk.get(attr + "diskId")
                or disk.get(attr + "format") != "http://www.vmware.com/interfaces/specifications/vmdk.html#streamOptimized"
                or disk.get(attr + "capacityAllocationUnits") != "byte * 2^20"):
            raise RuntimeError("OVA descriptor does not match release disk or architecture")
        image = Path(tmp) / "disk.vmdk"
        with image.open("wb") as output:
            shutil.copyfileobj(archive.extractfile(member), output)
        expected = [f"SHA256({descriptor})= {hashlib.sha256(xml).hexdigest()}",
                    f"SHA256({member})= {sha256_file(image)}"]
        if archive.extractfile(manifest).read().decode().splitlines() != expected:
            raise RuntimeError("OVA manifest mismatch")
        verify_ova_disk(source, image, int(disk.attrib[attr + "capacity"]) << 20, arch)


def verify_vm_config(z, name, source):
    import stat
    arch = Path(source).stem.split("-")[-1]
    folder = name.removesuffix(".zip") + "/"
    utm = name.endswith(".utm.zip")
    config = folder + ("config.plist" if utm else f"FIDOnt-CTAP23-{arch}.vmx")
    required = {config, folder + ("Data/" if utm else "") + source}
    optional = {folder, folder + "Data/", folder + "Data/efi_vars.fd"} if utm else {folder}
    names = set(z.namelist())
    if (len(names) != len(z.infolist()) or not required <= names or names - required - optional
            or any(stat.S_ISLNK(m.external_attr >> 16) for m in z.infolist())
            or z.getinfo(config).file_size > 1024**2):
        raise RuntimeError(f"Invalid VM archive layout in {name}")
    data = z.read(config)
    if utm:
        try:
            cfg = plistlib.loads(data)
            drive, = cfg["Drive"]
            cpu, target = ("aarch64", "virt") if arch == "arm64" else ("x86_64", "q35")
            if (cfg["Backend"] == "QEMU" and cfg["System"]["Architecture"] == cpu
                    and cfg["System"]["Target"] == target and cfg["QEMU"]["UEFIBoot"] is True
                    and drive["ImageName"] == source and drive["ImageType"] == "Disk"
                    and drive["Interface"] == "VirtIO"):
                return
        except (KeyError, ValueError, TypeError, plistlib.InvalidFileException) as exc:
            raise RuntimeError(f"Invalid UTM configuration in {name}") from exc
    else:
        fields = parse_vmx(data.decode(), name)
        expected = {"guestos": ARM_GUEST if arch == "arm64" else "debian12-64",
                    "firmware": "efi", "nvme0.present": "TRUE", "nvme0:0.present": "TRUE",
                    "nvme0:0.filename": source}
        if (all(fields.get(k) == v for k, v in expected.items())
                and [k for k, v in fields.items() if v.lower().endswith(".vmdk")] == ["nvme0:0.filename"]):
            return
    raise RuntimeError(f"Guest configuration does not match {name}")


def verify_vm(dist_dir, name, actual, builder, receipts):
    source = VM_SOURCES[name]
    record = builder["artifacts"][source]
    if name.endswith(".qcow2.xz"):
        check_record(name, builder["artifacts"].get(name), actual)
        with lzma.open(dist_dir / name) as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
            check_record(source, record, {"size_bytes": stream.tell(), "sha256": digest})
    else:
        receipt = receipts.get(name, {})
        check_record(name, receipt, actual)
        if receipt.get("source_image") != {"name": source, **record}:
            raise RuntimeError(f"{name}: wrong source image in conversion receipt")
    if name.endswith(".ova"):
        check_record(source, record, file_record(dist_dir / source))
        try:
            verify_ova(dist_dir / name, dist_dir / source, Path(source).stem.split("-")[-1])
        except (OSError, tarfile.TarError, ET.ParseError, KeyError, ValueError, subprocess.CalledProcessError) as exc:
            raise RuntimeError(f"{name}: OVA verification failed: {exc}") from exc
    if name.endswith(".zip"):
        member = name.removesuffix(".zip") + ("/Data/" if name.endswith(".utm.zip") else "/") + source
        with zipfile.ZipFile(dist_dir / name) as z:
            disks = [n for n in z.namelist() if n.endswith((".qcow2", ".vmdk"))]
            if disks != [member]:
                raise RuntimeError(f"Unexpected disk contents in {name}")
            with z.open(member) as stream:
                check_record(member, record, {"size_bytes": z.getinfo(member).file_size,
                                             "sha256": hashlib.file_digest(stream, "sha256").hexdigest()})
            verify_vm_config(z, name, source)
    return {"name": source, **record}


def write_cyclonedx_sbom(
    dist_dir: Path,
    release_version: str,
    fidont_commit: str,
    deps: list[dict],
    generated_at: str,
    inventories: dict,
) -> Path:
    from urllib.parse import quote
    components = []
    for d in deps:
        name = d["name"]
        ver = d["version"]
        src = d["source"]
        purl = f"pkg:cargo/{name}@{ver}"
        comp: dict = {
            "type": "library",
            "name": name,
            "version": ver,
            "purl": purl,
        }
        if src and src != "local":
            comp["externalReferences"] = [{"type": "distribution", "url": src}]
        components.append(comp)

    for guest, rows in sorted(inventories.items()):
        for name, version, arch, source, source_version in rows:
            purl = f"pkg:deb/debian/{quote(name, safe='')}@{quote(version, safe='')}?arch={arch}&distro=trixie"
            components.append({
                "type": "library", "name": name, "version": version, "purl": purl,
                "bom-ref": f"{guest}:{purl}",
                "properties": [
                    {"name": "fidont:guest", "value": guest},
                    {"name": "debian:source", "value": source},
                    {"name": "debian:source-version", "value": source_version},
                ],
            })

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_DNS, f'fidont-sbom-{release_version}-{fidont_commit}')}",
        "version": 1,
        "metadata": {
            "timestamp": generated_at,
            "component": {
                "type": "application",
                "name": "fidont-pi",
                "version": release_version,
                "purl": f"pkg:cargo/fidont-pi@{release_version}",
            },
        },
        "components": components,
    }
    sbom_path = dist_dir / "SBOM.cdx.json"
    sbom_path.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    return sbom_path


def write_intoto_provenance(
    dist_dir: Path,
    manifest: dict,
    artifacts: list[dict],
    sign_key: Path | None = None,
) -> tuple[Path, Path | None]:
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {"name": a["name"], "digest": {"sha256": a["sha256"]}}
            for a in artifacts
        ] + [{"name": manifest["sbom"]["file"], "digest": {"sha256": manifest["sbom"]["sha256"]}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://github.com/ve7jtb/fidont-vm/build/v1",
                "externalParameters": {
                    "provenance_verified": manifest["provenance_verified"],
                    "artifact_provenance": artifacts,
                    "source": manifest["sources"]["fidont_vm"],
                    "audit_status": manifest["security_audit"]["status"],
                    "audit": manifest["security_audit"],
                    "release_version": manifest["release_version"],
                    "fidont_vm_commit": manifest["sources"]["fidont_vm"]["commit"],
                    "opensk_commit": manifest["sources"]["opensk"]["rev"],
                    "rust_toolchain": manifest["toolchain"]["rust_toolchain_channel"],
                    "cargo_lock_sha256": manifest["cargo_lock_sha256"],
                },
            },
            "runDetails": {
                "metadata": {
                    "finishedOn": manifest["generated_at_utc"],
                },
            },
        },
    }
    prov_path = dist_dir / "PROVENANCE.intoto.jsonl"
    prov_path.write_text(json.dumps(statement, separators=(",", ":")) + "\n", encoding="utf-8")

    sig_path: Path | None = None
    if sign_key is not None:
        subprocess.run(
            ["ssh-keygen", "-Y", "sign", "-f", str(sign_key), "-n", "fidont-release", str(prov_path)],
            check=True,
        )
        candidate = prov_path.with_suffix(prov_path.suffix + ".sig")
        if not candidate.is_file() or not candidate.stat().st_size:
            raise RuntimeError("Signing produced no signature")
        sig_path = candidate
    return prov_path, sig_path


def write_release_manifest(
    repo_root: Path,
    dist_dir: Path,
    files: list[Path],
    skip_audit: bool = False,
    sign_key: Path | None = None,
    allow_missing_provenance: bool = False,
    qualification: Path | None = None,
    reference_commit: str | None = None,
) -> tuple[Path, list[Path]]:
    pi_runner = repo_root / "pi-runner"
    cargo_toml = tomllib.loads((pi_runner / "Cargo.toml").read_text(encoding="utf-8"))
    cargo_lock_bytes = (pi_runner / "Cargo.lock").read_bytes()
    cargo_lock = tomllib.loads(cargo_lock_bytes.decode("utf-8"))
    cargo_lock_sha256 = hashlib.sha256(cargo_lock_bytes).hexdigest()
    toolchain_path = pi_runner / "rust-toolchain.toml"
    toolchain_toml = tomllib.loads(toolchain_path.read_text(encoding="utf-8")) if toolchain_path.is_file() else {}

    release_version = cargo_toml.get("package", {}).get("version", "")
    fidont_commit = run_capture(["git", "rev-parse", "HEAD"], repo_root)
    opensk_dep = cargo_toml.get("dependencies", {}).get("opensk", {})
    opensk_rev = opensk_dep.get("rev", "")
    rust_toolchain = toolchain_toml.get("toolchain", {}).get("channel", "")
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    dirty = dirty_tree(repo_root)
    digest = source_digest(repo_root)
    verified = not (skip_audit or allow_missing_provenance or dirty)
    if dirty and not allow_missing_provenance:
        raise RuntimeError("Production release requires a clean checkout")
    expected = dict(builder_sha256=builder_digest(repo_root), source_sha256=digest, source_dirty=dirty, fidont_vm_version=release_version, fidont_vm_commit=fidont_commit,
                    opensk_commit=opensk_rev, rust_toolchain=rust_toolchain,
                    cargo_lock_sha256=cargo_lock_sha256)
    names = {f.name for f in files}
    if not names or len(names) != len(files) or any(f.parent.resolve() != dist_dir.resolve() for f in files):
        raise RuntimeError("Expected a nonempty list of distinct distribution files")
    if unknown := names - VM_SOURCES.keys() - BINARIES - BUNDLES - {METADATA}:
        raise RuntimeError(f"No provenance verifier for {sorted(unknown)}")
    if not verified and sign_key:
        raise RuntimeError("Cannot sign an unverified development manifest")
    vendor_sha = locked_vendor_digest(pi_runner)
    expected["vendor_sha256"] = vendor_sha
    dist_prov = {}
    receipts = {}
    if names & (set(VM_SOURCES) | BINARIES) and not allow_missing_provenance:
        if not (dist_dir / "BUILD_PROVENANCE.json").is_file():
            raise RuntimeError("Missing builder BUILD_PROVENANCE.json")
        dist_prov = verify_builder(dist_dir, expected, names)
        if any(n.endswith((".ova", ".zip")) for n in names):
            receipt_path = dist_dir / RECEIPT
            if not receipt_path.is_file():
                raise RuntimeError("Missing VM conversion receipts. Repackage from verified disks.")
            receipts = json.loads(receipt_path.read_text())
    if not allow_missing_provenance and not re.fullmatch("[0-9a-f]{40}", fidont_commit):
        raise RuntimeError("Missing checkout commit for release verification")

    audit_info = run_cargo_audit(pi_runner / "Cargo.lock", skip_audit=skip_audit)

    deps = sorted(
        (
            {
                "name": pkg.get("name", ""),
                "version": pkg.get("version", ""),
                "source": pkg.get("source", "local"),
            }
            for pkg in cargo_lock.get("package", [])
        ),
        key=lambda d: (d["name"], d["version"]),
    )

    artifacts = []
    for f in files:
        actual = file_record(f)
        if not actual["size_bytes"]:
            raise RuntimeError(f"Empty artifact {f.name}")
        embedded_prov = {}
        details = {}
        arch = infer_target_arch(f.name)
        if f.name in BUNDLES:
            embedded_prov = verify_tarball_provenance(
                f, release_version, fidont_commit, opensk_rev, rust_toolchain,
                cargo_lock_sha256, digest, expected["builder_sha256"], dirty, vendor_sha, allow_missing_provenance,
            )
            if embedded_prov.get("bundle_kind") == "release" and not allow_missing_provenance and not dist_prov:
                if not (dist_dir / "BUILD_PROVENANCE.json").is_file():
                    raise RuntimeError("Missing independent builder records for release archive")
                dist_prov = verify_builder(dist_dir, expected, names)
            details["bundle_kind"] = embedded_prov.get("bundle_kind")
            if "application" in embedded_prov:
                details["application"] = embedded_prov["application"]
            if embedded_prov:
                details["executables"] = {k: v for k, v in embedded_prov["artifacts"].items() if k.startswith("bin/")}
                details["inventory_entries"] = len(embedded_prov["artifacts"])
                for key, rec in embedded_prov["artifacts"].items():
                    binary = "fidont-pi-arm64" if key == "bin/fidont-pi" else Path(key).name
                    if key.startswith("bin/") and binary in BINARIES and dist_prov:
                        check_record(key, dist_prov["artifacts"].get(binary), rec)
        elif f.name == METADATA:
            check_record(f.name, file_record(repo_root / "metadata" / METADATA), actual)
        elif dist_prov:
            details["source_archive_sha256"] = dist_prov["source_archive_sha256"]
            if f.name in VM_SOURCES:
                details["source_image"] = verify_vm(dist_dir, f.name, actual, dist_prov, receipts)
                details["base_image"] = dist_prov["base_images"][arch]
            else:
                check_record(f.name, dist_prov["artifacts"].get(f.name), actual)
            if f.name in VM_SOURCES or f.name.startswith("fidont-pi-"):
                details["application"] = dist_prov["applications"][arch]
        built_at = (
            embedded_prov.get("built_at_utc")
            or dist_prov.get("built_at_utc")
            or datetime.fromtimestamp(f.stat().st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        )
        artifacts.append(
            {
                "name": f.name,
                **actual,
                **details,
                "target_arch": embedded_prov.get("target_arch") or infer_target_arch(f.name),
                "fidont_vm_version": release_version,
                "fidont_vm_commit": fidont_commit,
                "opensk_commit": opensk_rev,
                "rust_toolchain": rust_toolchain,
                "cargo_lock_sha256": cargo_lock_sha256,
                "built_at_utc": built_at,
                "provenance_verified": verified,
            }
        )

    inventories = (dist_prov or {}).get("debian_packages", {})
    sbom_path = write_cyclonedx_sbom(dist_dir, release_version, fidont_commit, deps, generated_at, inventories)
    extra_outputs = [sbom_path]

    qualified = None
    if qualification or reference_commit:
        if not verified or not qualification or not reference_commit:
            raise RuntimeError("Qualification requires verified inputs, evidence and reference commit")
        import subprocess as gate_process, sys as gate_sys
        qualified = json.loads(gate_process.check_output([
            gate_sys.executable, "-B", str(Path(__file__).parent/"qualification/gate.py"),
            str(qualification), "--profile", "release", "--vm", fidont_commit,
            "--reference", reference_commit, "--provenance", str(dist_dir/"BUILD_PROVENANCE.json")]))
    manifest = {
        **({"qualification":qualified} if qualified else {}),
        "schema_version": 3,
        "provenance_verified": verified,
        "release_version": release_version,
        "generated_at_utc": generated_at,
        "cargo_lock_sha256": cargo_lock_sha256,
        "sources": {
            "fidont_vm": {
                "commit": fidont_commit,
                "tag": run_capture(["git", "describe", "--tags", "--exact-match"], repo_root),
                "branch": run_capture(["git", "rev-parse", "--abbrev-ref", "HEAD"], repo_root),
                "dirty": dirty, "builder_sha256": expected["builder_sha256"], "source_sha256": digest, "vendor_sha256": vendor_sha,
            },
            "opensk": {
                "git": opensk_dep.get("git", ""),
                "rev": opensk_rev,
                "branch": opensk_dep.get("branch", ""),
            },
        },
        "toolchain": {
            "rust_toolchain_channel": rust_toolchain,
            "rust_toolchain_targets": toolchain_toml.get("toolchain", {}).get("targets", []),
            "rustc_version": run_capture(["rustc", "--version", "--verbose"], pi_runner),
            "cargo_version": run_capture(["cargo", "--version"], pi_runner),
        },
        "security_audit": audit_info,
        "sbom": {
            "format": "CycloneDX-1.5",
            "file": sbom_path.name,
            "sha256": sha256_file(sbom_path),
        },
        "dependencies_count": len(deps),
        "dependencies": deps,
        "artifacts": artifacts,
    }

    prov_path, sig_path = write_intoto_provenance(dist_dir, manifest, artifacts, sign_key=sign_key)
    extra_outputs.append(prov_path)
    if sig_path is not None:
        extra_outputs.append(sig_path)
    manifest["provenance"] = {
        "format": "in-toto/SLSA-v1",
        "file": prov_path.name,
        "sha256": sha256_file(prov_path),
        "signed": sig_path is not None,
        "signature_file": sig_path.name if sig_path is not None else "",
    }

    manifest_path = dist_dir / "RELEASE_MANIFEST.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest_path, extra_outputs


def write_checksums(dist_dir: Path, files: list[Path]) -> Path:
    sums_path = dist_dir / "SHA256SUMS.txt"
    rows = []
    for f in files:
        rows.append(f"{sha256_file(f)}  {f.name}")
    sums_path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    return sums_path


def main() -> int:
    ap = argparse.ArgumentParser()
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dist-dir")
    mode.add_argument("--import-arm64-ova", nargs=2, metavar=("OVA", "NEW_DIRECTORY"),
                      help="Import a trusted FIDOnt ARM64 OVA into VMware Fusion")
    ap.add_argument("--skip-audit", action="store_true", help="Skip cargo audit check (not for production releases)")
    ap.add_argument("--manifest-only", action="store_true", help="Only generate RELEASE_MANIFEST.json and SHA256SUMS.txt for existing dist artifacts")
    ap.add_argument("--sign-key", type=Path, default=None, help="Optional SSH private key to sign PROVENANCE.intoto.jsonl via ssh-keygen -Y sign")
    ap.add_argument("--allow-missing-provenance", action="store_true", help="Allow missing BUILD_PROVENANCE.json (for local dev only)")
    ap.add_argument("--qualification", type=Path, help="Require matching two-guest release evidence")
    ap.add_argument("--reference-commit", help="Expected clean conformance revision")
    args = ap.parse_args()
    if args.import_arm64_ova:
        print(import_arm_ova(*(Path(x).expanduser().resolve() for x in args.import_arm64_ova)))
        return 0
    dist_dir = Path(args.dist_dir).expanduser().resolve()
    repo_root = Path(__file__).resolve().parent.parent

    release_files: list[Path] = []
    if args.manifest_only:
        if not args.allow_missing_provenance and (dist_dir / RECEIPT).is_file():
            for name in json.loads((dist_dir / RECEIPT).read_text()):
                if name not in VM_SOURCES or not (dist_dir / name).is_file():
                    raise RuntimeError(f"Missing or unexpected recorded VM package: {name}")
        for name in sorted(set(VM_SOURCES) | BINARIES | BUNDLES | {METADATA}):
            p = dist_dir / name
            if p.is_file():
                release_files.append(p)
    else:
        receipts = {}
        for arch in TARGETS:
            source = dist_dir / f"fidont-ctap23-{arch}.vmdk"
            before = file_record(source)
            qcow = dist_dir / f"fidont-ctap23-{arch}.qcow2"
            qcow_record = file_record(qcow)
            print(f"==> Packaging {arch} UTM bundle...")
            utm_zip = build_utm_bundle(dist_dir, arch)
            print(f"==> Packaging {arch} VMware (.vmwarevm.zip) + OVA...")
            vmw_zip, ova = build_vmware_and_ova(dist_dir, arch)
            qcow2_xz = dist_dir / f"FIDOnt-CTAP23-{arch}.qcow2.xz"
            check_record(source.name, before, file_record(dist_dir / f"FIDOnt-CTAP23-{arch}.vmwarevm" / source.name))
            for package, disk, digest in ((ova, source, before), (vmw_zip, source, before), (utm_zip, qcow, qcow_record)):
                receipts[package.name] = {**file_record(package), "source_image": {"name": disk.name, **digest}}
            release_files.extend([utm_zip, vmw_zip, ova, qcow2_xz])
        (dist_dir / RECEIPT).write_text(json.dumps(receipts, indent=2) + "\n")

        for extra_name in sorted(BUNDLES):
            extra_src = repo_root.parent / extra_name
            if (dist_dir / extra_name).is_file():
                release_files.append(dist_dir / extra_name)
            elif extra_src.is_file():
                dst_extra = dist_dir / extra_src.name
                shutil.copy2(extra_src, dst_extra)
                release_files.append(dst_extra)

        mds_file = repo_root / "metadata" / METADATA
        if mds_file.is_file():
            dst_mds = dist_dir / mds_file.name
            shutil.copy2(mds_file, dst_mds)
            release_files.append(dst_mds)

    guests = {infer_target_arch(f.name) for f in release_files if f.name in VM_SOURCES}
    if guests and not args.allow_missing_provenance:
        build = json.loads((dist_dir / "BUILD_PROVENANCE.json").read_text())
        for arch in guests:
            kernel = build["base_images"][arch]["guest_kernel"]
            required = {"linux-image-" + kernel, "passwd", "login.defs"}
            rows = build["debian_packages"][arch]
            if not required.issubset(row[0] for row in rows):
                raise RuntimeError(f"Incomplete Debian inventory for {arch}")

    manifest, extra_outputs = write_release_manifest(
        repo_root,
        dist_dir,
        release_files,
        skip_audit=args.skip_audit,
        sign_key=args.sign_key,
        allow_missing_provenance=args.allow_missing_provenance,
        qualification=args.qualification, reference_commit=args.reference_commit,
    )
    print(f"==> Wrote {manifest}")
    sums = write_checksums(dist_dir, release_files + extra_outputs + [manifest])
    print(sums.read_text(encoding="utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
