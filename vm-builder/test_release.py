"""Offline regression tests for package-all.py using disposable builder outputs."""
import io
import lzma
import shutil
import importlib.util
import json
from pathlib import Path
import tarfile
import tempfile
import tomllib
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("packager", ROOT / "vm-builder/package-all.py")
pkg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pkg)
from release_provenance import source_digest, source_files, verify_algorithms, PROFILE, bundle_inventory, file_record


class CcidTraceTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("compare", ROOT / "vm-builder/qualification/compare.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.check = module.compare_ccid
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.daemon = self.directory / "daemon.hashes"
        self.host = self.directory / "helper.hashes"
        self.records = [f"ccid-digest {{}} {i} {'a'*64} {str(i)*64} 566\n" for i in (1, 2)]
        self.daemon.write_text("".join(r.format(s) for r in self.records for s in ("opensk", "applet")))
        self.host.write_text("".join(r.format(s) for r in self.records for s in ("helper", "runner")))

    def test_complete_comparison(self):
        self.assertEqual(self.check(self.directory, 2), {"exchanges": 2, "runner": 2})

    def test_same_length_corruption(self):
        self.host.write_text(self.host.read_text().replace("1"*64, "b"*64, 1))
        with self.assertRaisesRegex(ValueError, "helper"):
            self.check(self.directory, 2)

    def test_missing_or_reordered(self):
        lines = self.host.read_text().splitlines(keepends=True)
        for variant in (lines[:-1], lines[2:] + lines[:2], [], lines + lines):
            self.host.write_text("".join(variant))
            with self.assertRaises(ValueError):
                self.check(self.directory, 2)


class ReleaseTests(unittest.TestCase):
    def test_single_image_builder(self):
        self.assertFalse((ROOT / "pi-runner/utm/build-utm-image.sh").exists())
        script = (ROOT / "vm-builder/build-vm-image.sh").read_text()
        self.assertIn('-ef /var/lib/fidont/store.bin', script)
        self.assertIn('--validate-release-store', script)
        self.assertIn('store.initialize', script)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dist = Path(temp.name)
        runner = ROOT / "pi-runner"
        cargo = tomllib.loads((runner / "Cargo.toml").read_text())
        tool = tomllib.loads((runner / "rust-toolchain.toml").read_text())
        self.vendor = {"pi-runner/.cargo/config.toml": b"config", "pi-runner/vendor/example/lib.rs": b"source"}
        vendor_sha = pkg.vendor_digest({k: {"sha256": pkg.hashlib.sha256(v).hexdigest()} for k, v in self.vendor.items()})
        self.source = {
            "vendor_sha256": vendor_sha, "builder_sha256": pkg.builder_digest(ROOT),
            "source_sha256": source_digest(ROOT), "source_dirty": False,
            "fidont_vm_version": cargo["package"]["version"],
            "fidont_vm_commit": "a" * 40,
            "opensk_commit": cargo["dependencies"]["opensk"]["rev"],
            "rust_toolchain": tool["toolchain"]["channel"],
            "cargo_lock_sha256": pkg.sha256_file(runner / "Cargo.lock"),
        }
        self.app = {"version": self.source["fidont_vm_version"], "build": {
            "source_sha256": self.source["source_sha256"], "vendor_sha256": vendor_sha,
            "fidont_commit": self.source["fidont_vm_commit"],
            "opensk_commit": self.source["opensk_commit"],
            "rust_toolchain": self.source["rust_toolchain"],
            "target": pkg.TARGETS["arm64"], **PROFILE,
        }}
        self.exe = self.dist / "fidont-pi-arm64"
        self.exe.write_bytes(b"FIDONT_BUILD_IDENTITY=" + json.dumps(self.app).encode() + b"\0")
        self.disk = self.dist / "fidont-ctap23-arm64.qcow2"
        self.compressed = self.dist / "FIDOnt-CTAP23-arm64.qcow2.xz"
        self.ova = self.dist / "FIDOnt-CTAP23-arm64.ova"
        self.vmdk = self.dist / "fidont-ctap23-arm64.vmdk"
        for p in (self.disk, self.compressed, self.vmdk, self.dist / "fidont-ctap23-arm64-stream.vmdk",
                  self.dist / "fidont-provision-store-linux-arm64"):
            p.write_bytes(p.name.encode())
        self.helpers = {arch: {k: self.source[k] for k in ("fidont_vm_commit","fidont_vm_version","opensk_commit","source_sha256","vendor_sha256","rust_toolchain")}
                        | {"target": target} for arch, target in pkg.TARGETS.items()}
        (self.dist / "fidont-provision-store-linux-arm64").write_bytes(self.helper("arm64"))
        self.compressed.write_bytes(lzma.compress(self.disk.read_bytes()))
        self.records = {p.name: file_record(p) for p in self.dist.iterdir()}
        self.builder = {
            **self.source, "helpers": self.helpers, "artifacts": self.records, "applications": {"arm64": self.app},
            "schema_version": 2, "source_archive_sha256": "c"*64,
            "base_images": {"arm64": {"verified": True, "base_image_sha256": "e"*64}},
        }
        self.make_ova()
        self.disk_check = self.enterContext(patch.object(pkg, "verify_ova_disk"))
        self.receipts = {}
        self.bind(self.ova, self.vmdk)

    def make_ova(self, arch="arm64", ref="file1", size=4, guest="arm-debian12-64Guest"):
        disk = self.ova.stem + "-disk1.vmdk"
        files = {self.ova.stem + ".ovf": f"""
<o:Envelope xmlns:o="http://schemas.dmtf.org/ovf/envelope/1"
 xmlns:r="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ResourceAllocationSettingData"
 xmlns:vmw="http://www.vmware.com/schema/ovf">
 <o:References><o:File o:id="file1" o:size="{size}" o:href="{disk}"/></o:References>
 <o:DiskSection><o:Disk o:fileRef="{ref}" o:diskId="d" o:capacity="1168"
 o:capacityAllocationUnits="byte * 2^20"
 o:format="http://www.vmware.com/interfaces/specifications/vmdk.html#streamOptimized"/></o:DiskSection>
 <o:VirtualSystem><o:Name>FIDOnt CTAP 2.3 ({arch})</o:Name>
 <o:OperatingSystemSection vmw:osType="{guest}"/>
 <o:VirtualHardwareSection><o:Item><r:ResourceType>17</r:ResourceType>
 <r:HostResource>ovf:/disk/d</r:HostResource></o:Item></o:VirtualHardwareSection>
 </o:VirtualSystem></o:Envelope>""".encode(), disk: b"disk"}
        files[self.ova.stem + ".mf"] = "".join(
            f"SHA256({name})= {pkg.hashlib.sha256(data).hexdigest()}\n"
            for name, data in files.items()).encode()
        with tarfile.open(self.ova, "w") as archive:
            for name, data in files.items():
                entry = tarfile.TarInfo(name)
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))

    def fake_ovftool(self, args, check):
        self.assertTrue(check)
        target = Path(args[-1])
        if target.suffix == ".ovf":
            # Reproduce Fusion 26 losing the ARM type on export.
            self.make_ova(guest="otherGuest")
            with tarfile.open(self.ova) as archive:
                for member in archive:
                    (target.parent / member.name).write_bytes(archive.extractfile(member).read())
            return
        self.assertEqual(target.parent.suffix, ".vmwarevm")
        disk = target.stem + "-disk1.vmdk"
        (target.parent / disk).write_bytes(b"disk")
        target.write_text(f'guestos = "{self.import_guest}"\nfirmware = "efi"\n'
                          f'nvme0:0.fileName = "{disk}"\n')

    def test_arm_ova_round_trip(self):
        self.import_guest = "other"
        with patch.object(pkg, "OVFTOOL", self.exe), patch.object(
                pkg.subprocess, "run", side_effect=self.fake_ovftool):
            _, ova = pkg.build_vmware_and_ova(self.dist, "arm64")
            pkg.verify_ova(ova, self.vmdk, "arm64")
            for guest in ("other", "arm-debian12-64"):
                self.import_guest = guest
                vmx = pkg.import_arm_ova(ova, self.dist / guest)
                self.assertIn('guestos = "arm-debian12-64"', vmx.read_text())
                with self.assertRaises(FileExistsError):
                    pkg.import_arm_ova(ova, self.dist / guest)
            self.import_guest = "debian12-64"
            with self.assertRaisesRegex(RuntimeError, "configuration"):
                pkg.import_arm_ova(ova, self.dist / "wrong")
            self.make_ova(guest="otherGuest")
            with self.assertRaisesRegex(RuntimeError, "descriptor"):
                pkg.import_arm_ova(ova, self.dist / "generic")

    def test_ova_requires_matching_contents_even_with_new_receipt(self):
        self.ova.write_bytes(b"converted")
        for options in (None, dict(guest="otherGuest"), dict(guest="debian12_64Guest"), dict(arch="amd64"), dict(ref="wrong"), dict(size=3)):
            if options:
                self.make_ova(**options)
            self.bind(self.ova, self.vmdk)
            with self.assertRaisesRegex(RuntimeError, "OVA"):
                self.run_manifest(self.ova)
        self.disk_check.assert_not_called()
        self.make_ova()
        self.bind(self.ova, self.vmdk)
        self.disk_check.side_effect = pkg.subprocess.CalledProcessError(1, "qemu-img")
        with self.assertRaisesRegex(RuntimeError, "OVA"):
            self.run_manifest(self.ova)

    def helper(self, arch):
        return b"FIDONT_PROVISION_IDENTITY=" + json.dumps(self.helpers[arch]).encode() + b"\0"

    def bind(self, output, disk):
        self.receipts[output.name] = {**file_record(output), "source_image": {"name": disk.name, **file_record(disk)}}
        (self.dist / pkg.RECEIPT).write_text(json.dumps(self.receipts))

    def run_manifest(self, *files, **kwargs):
        (self.dist / "BUILD_PROVENANCE.json").write_text(json.dumps(self.builder))
        with (patch.object(pkg, "run_capture", return_value=self.source["fidont_vm_commit"]),
              patch.object(pkg, "locked_vendor_digest", return_value=self.source["vendor_sha256"]),
              patch.object(pkg, "dirty_tree", return_value=kwargs.pop("dirty", False)),
              patch.object(pkg, "run_cargo_audit", return_value={"status": "passed"})):
            path, _ = pkg.write_release_manifest(ROOT, self.dist, list(files), **kwargs)
        return json.loads(path.read_text())

    def test_cleanup_preserves_run_inputs_and_outputs(self):
        import subprocess
        text = (ROOT / "vm-builder/build-touchly2.sh").read_text()
        gate = text.index("if $images && ! $keep_intermediates;")
        self.assertLess(text.index("verify_outputs(Path("), gate)
        cleanup = text[gate:text.index("if $deploy; then",gate)]
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp)
            for name in ("source", "out", "base", "cache", "repack-arm64", "repack-amd64"):
                (run/name).mkdir()
            for arch in ("arm64", "amd64"):
                (run/f"disk-{arch}.raw").touch()
            script = """
set -eu
run=$1
images=true
keep_intermediates=$2
sudo(){ test "$1" = rm; rmdir "$5"; }
""" + cleanup
            for keep in ("true","false"):
                subprocess.run(["bash","-c",script,"test",tmp,keep],check=True)
                for name in ("source","out","base","cache"):
                    self.assertTrue((run/name).is_dir())
                for arch in ("arm64","amd64"):
                    self.assertEqual((run/f"disk-{arch}.raw").exists(),keep=="true")
                    self.assertEqual((run/f"repack-{arch}").exists(),keep=="true")

    def test_guest_copy_excludes_host_material(self):
        import subprocess
        source = (ROOT / "vm-builder/build-touchly2.sh").read_text()
        selection = source[source.index('  sudo tar -C "$MNT"'):source.index('    | sudo tar')]
        selection = selection.replace("sudo ", "").replace("--xattrs --acls --one-file-system", "")
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for name in "bin boot etc lib sbin usr var/lib/dpkg var/lib/pam var/lib/systemd".split():
                (base / name).mkdir(parents=True)
            for name in ("home/demo/file", "root/.history", "tmp/test", "var/tmp/test",
                         "var/backups/store.bin", "var/lib/fidont/scp_keys.bin",
                         "etc/machine-id", "etc/ssh/ssh_host_ed25519_key",
                         "var/lib/systemd/random-seed", "usr/bin/approved"):
                path = base / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("fixture")
            data = subprocess.check_output(["bash", "-c", 'export COPYFILE_DISABLE=1; MNT=$1; extra=();' + selection, "test", tmp])
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                self.assertEqual([f.name for f in archive if f.isfile()], ["usr/bin/approved"])

    def test_audit_requires_complete_clean_result(self):
        good = {"database": {"advisory-count": 1}, "vulnerabilities": {"count": 0, "found": False, "list": []}}
        with patch.object(pkg.shutil, "which", return_value="cargo-audit"), patch.object(pkg.subprocess, "run") as run:
            result = run.return_value
            result.returncode = 0
            result.stdout = json.dumps(good)
            self.assertEqual(pkg.run_cargo_audit(self.disk, False)["status"], "passed")
            for data in ("", "bad", "{}", "[]", json.dumps(good | {"database": {}}),
                         json.dumps(good | {"vulnerabilities": {"found": True, "count": 0, "list": []}})):
                result.stdout = data
                with self.assertRaises(RuntimeError):
                    pkg.run_cargo_audit(self.disk, False)

    def test_builder_drift_rejected(self):
        from release_provenance import BUILDERS
        for path in BUILDERS:
            dest = self.dist / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / path, dest)
        self.assertEqual(pkg.builder_digest(self.dist), self.source["builder_sha256"])
        script = self.dist / "vm-builder/build-touchly2.sh"
        with script.open("a") as out:
            out.write("# drift")
        self.builder["builder_sha256"] = pkg.builder_digest(self.dist)
        with self.assertRaisesRegex(RuntimeError, "builder_sha256"):
            self.run_manifest(self.exe)
        script.unlink()
        with self.assertRaises(RuntimeError):
            pkg.builder_digest(self.dist)

    def test_release_policy(self):
        with self.assertRaisesRegex(RuntimeError, "clean checkout"):
            self.run_manifest(self.exe, dirty=True)
        self.assertFalse(self.run_manifest(self.exe, skip_audit=True)["provenance_verified"])
        with self.assertRaisesRegex(RuntimeError, "Cannot sign"):
            self.run_manifest(self.exe, skip_audit=True, sign_key=self.disk)

    def test_qualification_checks_sources_before_loading_scripts(self):
        import subprocess
        script = (ROOT / "vm-builder/qualify-touchly2.sh").read_text()
        gate = script.split("<<'VERIFY'\n")[1].split("\nVERIFY")[0]
        self.assertLess(script.index("verify_outputs(out,"), script.index("source scripts/deploy.sh"))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "source/fidont-pi-bundle"
            gadget = root / "pi-runner/scripts/fidont-usb-gadget.sh"
            gadget.parent.mkdir(parents=True)
            gadget.write_text("original")
            (root / "BUILD_PROVENANCE.json").write_text(json.dumps({
                "artifacts": {gadget.relative_to(root).as_posix():file_record(gadget)}}))
            with tarfile.open(Path(tmp) / "source.tar.gz", "w:gz") as tar:
                tar.add(root, arcname=root.name)
            gadget.write_text("modified")
            proc = subprocess.run(["python3", "-IB", "-c", gate], cwd=tmp, capture_output=True)
            self.assertIn(b"source inventory mismatch", proc.stderr)

    def test_predeploy_gate(self):
        from release_provenance import verify_outputs
        out = self.dist / "gate"
        out.mkdir()
        records = {}
        for name in ("fidont-pi-arm64", "fidont-provision-store-linux-arm64"):
            shutil.copyfile(self.dist / name, out / name)
            records[name] = file_record(out / name)
        archive = self.dist / "source.tar.gz"
        archive.write_bytes(b"source")
        manifest = {**self.source, "schema_version": 2,
                    "source_archive_sha256": file_record(archive)["sha256"], "applications": {"arm64": self.app},
                    "helpers": {"arm64": self.helpers["arm64"]}, "base_images": {}, "artifacts": records}
        path = out / "BUILD_PROVENANCE.json"
        for changes in ({"schema_version": 1}, {"source_archive_sha256": None},
                        {"source_archive_sha256": "d"*64}):
            path.write_text(json.dumps(manifest | changes))
            with self.assertRaises(RuntimeError):
                verify_outputs(out, True, False, self.source)
        for group in ("applications", "helpers"):
            path.write_text(json.dumps(manifest | {group: {"arm64": {}}}))
            with self.assertRaisesRegex(RuntimeError, "compiled markers"):
                verify_outputs(out, True, False, self.source)
        path.write_text(json.dumps(manifest))
        verify_outputs(out, True, False, self.source)
        with self.assertRaises(RuntimeError):
            verify_outputs(out, True, False, self.source | {"opensk_commit": "b"*40})
        for images in (True, False):
            with self.assertRaisesRegex(RuntimeError, "Incomplete"):
                verify_outputs(out, False, images, self.source)
        (out / "fidont-pi-arm64").write_bytes(b"corrupted")
        with self.assertRaises(RuntimeError):
            verify_outputs(out, True, False, self.source)
        script = (ROOT / "vm-builder/build-touchly2.sh").read_text()
        gate = script.index("verify_outputs(Path(")
        self.assertLess(script.index("guest-units"), gate)
        self.assertLess(gate, script.index("if $deploy; then"))
        self.assertLess(gate, script.index("deploy_candidate "))
        installer = (ROOT / "pi-runner/install-pi5.sh").read_text()
        self.assertLess(installer.index("verify_helper(helper.read_bytes()"), installer.index("deploy_candidate "))
        self.assertLess(installer.index("deploy_candidate "), installer.index('install -m 0755 "$runner"'))

    def test_base_verification_requires_frozen_inputs(self):
        from release_provenance import verify_outputs
        out = self.dist / "out"
        out.mkdir()
        for name in self.records:
            shutil.copyfile(self.dist / name, out / name)
        archive = self.dist / "source.tar.gz"
        archive.write_bytes(b"source")
        base = self.dist / "base"
        base.mkdir()
        image = base / self.disk.name
        image.write_bytes(b"base")
        digest = file_record(image)["sha256"]
        manifest = self.builder | {"helpers": {"arm64": self.helpers["arm64"]},
                                   "source_archive_sha256": file_record(archive)["sha256"]}
        path = out / "BUILD_PROVENANCE.json"
        for record in ({}, {"verified": True, "base_image_sha256": digest},
                       {"verified": False, "base_image_sha256": digest}):
            manifest["base_images"]["arm64"] = record
            path.write_text(json.dumps(manifest))
            with self.assertRaises(RuntimeError):
                verify_outputs(out, True, True, self.source)
        verify_outputs(out, True, True, self.source, True)
        record["verified"] = True
        path.write_text(json.dumps(manifest))
        (base / "BASE_IMAGES.sha256").write_text(f"{digest}  {image.name}\n")
        verify_outputs(out, True, True, self.source)
        image.write_bytes(b"changed")
        with self.assertRaises(RuntimeError):
            verify_outputs(out, True, True, self.source)

    def test_ignored_source(self):
        import subprocess
        root = self.dist / "git"
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        (root / ".gitignore").write_text("target/\n")
        ignored = root / "pi-runner/src/target/local.rs"
        ignored.parent.mkdir(parents=True)
        ignored.write_text("// ignored")
        with self.assertRaisesRegex(RuntimeError, "Unexpected source"):
            list(source_files(root))

    def test_vm_metadata(self):
        from vm_metadata import check
        folder = ROOT / "metadata"
        live = json.loads((folder / "fidont_mds3_metadata.json").read_text())
        live["authenticatorGetInfo"]["encIdentifier"] = "per-request"
        check(folder, live)
        live["authenticatorGetInfo"]["remainingDiscoverableCredentials"] = 1
        check(folder, live)
        with tempfile.TemporaryDirectory() as tmp:
            copy = shutil.copytree(folder, Path(tmp) / "metadata")
            path = copy / "fidont_mds3_metadata.json"
            for key in ("attestationRootCertificates", "mtcTrustAnchors"):
                bad = dict(live)
                del bad[key]
                with self.assertRaisesRegex(ValueError, "provisioned VM"):
                    check(folder, bad)
                path.write_text(json.dumps(bad))
                with self.assertRaisesRegex(ValueError, "fidont_mds3_metadata"):
                    check(copy, live, write=True)
        live["authenticatorGetInfo"]["firmwareVersion"] += 1
        with self.assertRaises(ValueError):
            check(folder, live)

    def bound_metadata(self, live):
        anchor = live["mtcTrustAnchors"][0]
        key = anchor["batchKeys"][0]
        sub = anchor["subtrees"][0]
        guid = live["authenticatorGetInfo"]["aaguid"]
        digest = "a" * 64
        evidence = (f"batch {guid} {digest} {anchor['caId']} {key['serial']} "
                    f"{sub['start']} {sub['end']} {sub['rootHash']} {key['coseKey']}")
        enterprise = live["mtcTrustAnchors"][1]
        sub = enterprise["subtrees"][0]
        serial = (sub["logNumber"] << 48) + sub["start"]
        evidence += (f"\nenterprise {guid} {digest} {enterprise['caId']} {serial} "
                     f"{sub['start']} {sub['end']} {sub['rootHash']} {key['coseKey']}")
        return {"statement": live, "store_sha256": digest}, evidence

    def test_metadata_set_transaction(self):
        from vm_metadata import check
        folder = shutil.copytree(ROOT / "metadata", self.dist / "statements")
        first = folder / "fidont_mds3_metadata.json"
        last = folder / "metadata_mldsa87_mtc.json"
        original = first.read_bytes()
        live = json.loads(original)
        live["authenticatorGetInfo"]["firmwareVersion"] += 1
        live["authenticatorVersion"] += 1
        envelope, evidence = self.bound_metadata(live)
        saved = last.read_bytes()
        last.write_text("{}")
        with self.assertRaises(ValueError):
            check(folder, envelope, write=True, evidence=evidence)
        self.assertEqual(first.read_bytes(), original)
        last.write_bytes(saved)
        with patch("vm_metadata.exchange", side_effect=OSError("failed swap")):
            with self.assertRaises(OSError):
                check(folder, envelope, write=True, evidence=evidence)
        self.assertEqual(first.read_bytes(), original)
        check(folder, envelope, write=True, evidence=evidence)
        check(folder, live)

    def test_attestation_profile_consistency(self):
        from vm_metadata import check
        folder = shutil.copytree(ROOT / "metadata", self.dist / "metadata")
        first = folder / "fidont_mds3_metadata.json"
        original = first.read_bytes()
        for formats, types in [(["packed"], ["basic_full", "basic_surrogate"]),
                               (["mtc", "packed"], ["basic_surrogate"]), (["mtc", "packed"], ["basic_full", "basic_surrogate"])]:
            live = json.loads(original)
            live["attestationFormats"] = live["authenticatorGetInfo"]["attestationFormats"] = formats
            live["attestationTypes"] = types
            envelope, proof = self.bound_metadata(live)
            with self.assertRaisesRegex(ValueError, "formats or types"):
                check(folder, envelope, write=True, evidence=proof)
            self.assertEqual(first.read_bytes(), original)

    def test_pin_policy(self):
        from vm_metadata import validate_info
        live = json.loads((ROOT / "metadata/fidont_mds3_metadata.json").read_text())
        info = live["authenticatorGetInfo"]
        info["options"]["alwaysUv"] = True
        with self.assertRaisesRegex(ValueError, "PIN policy"):
            validate_info(live)
        details = live["userVerificationDetails"]
        live["userVerificationDetails"] = [details[0], details[-1]]
        validate_info(live)
        info["minPINLength"] = 10
        with self.assertRaisesRegex(ValueError, "PIN policy"):
            validate_info(live)
        for method in live["userVerificationDetails"]:
            method[-1]["caDesc"]["minLength"] = 10
        validate_info(live)

    def test_inconsistent_live_info(self):
        from vm_metadata import check
        folder = shutil.copytree(ROOT / "metadata", self.dist / "metadata")
        first = folder / "fidont_mds3_metadata.json"
        original = first.read_bytes()
        for key, value in (("algorithms", []), ("versions", ["U2F_V2"]), ("aaguid", "00"*16),
                           ("attestationFormats", []), ("firmwareVersion", 0)):
            live = json.loads(original)
            live["authenticatorGetInfo"][key] = value
            with self.assertRaises(ValueError):
                check(folder, live, write=True)
            self.assertEqual(first.read_bytes(), original)

    def test_concurrent_edit(self):
        import vm_metadata as vm
        folder = shutil.copytree(ROOT / "metadata", self.dist / "metadata")
        live = json.loads((folder / "fidont_mds3_metadata.json").read_text())
        swap = vm.exchange

        def race(stage, folder):
            (folder / "notes").write_text("concurrent")
            swap(stage, folder)

        with patch("vm_metadata.exchange", side_effect=race):
            with self.assertRaisesRegex(RuntimeError, "preserved"):
                envelope, evidence = self.bound_metadata(live)
                vm.check(folder, envelope, write=True, evidence=evidence)
        self.assertEqual(next(self.dist.rglob("notes")).read_text(), "concurrent")

    def test_mtc_binding(self):
        from vm_metadata import check
        folder = shutil.copytree(ROOT / "metadata", self.dist / "metadata")
        live = json.loads((folder / "fidont_mds3_metadata.json").read_text())
        envelope, evidence = self.bound_metadata(live)
        check(folder, envelope, evidence=evidence)
        with self.assertRaisesRegex(ValueError, "requires matching"):
            check(folder, live, write=True)
        batch, enterprise = evidence.splitlines()
        for incomplete in (batch, enterprise, batch + "\n" + batch):
            with self.assertRaises(ValueError):
                check(folder, envelope, evidence=incomplete)
        for field in (1, 2, 6, 7, 8):
            bad = batch.split()
            bad[field] = "0" * len(bad[field])
            with self.assertRaises(ValueError):
                check(folder, envelope, write=True, evidence=" ".join(bad) + "\n" + enterprise)
        live["aaguid"] = "11111111-1111-1111-1111-111111111111"
        live["authenticatorGetInfo"]["aaguid"] = "1" * 32
        with self.assertRaisesRegex(ValueError, "different store or AAGUID"):
            check(folder, envelope, write=True, evidence=evidence)

    def test_ordered_algorithm_identity(self):
        status = {"algorithms": {"credential": [{"alg": n, "enabled": True} for n in [-7, -9]]}}
        def check(ids):
            verify_algorithms(status, {"algorithms": [{"alg": n, "type": "public-key"} for n in ids]})
        check([-7, -9])
        for ids in ([-9, -7], [-7, -7], [-7, -8]):
            with self.assertRaises(RuntimeError):
                check(ids)

    def test_valid_inventory_and_statement(self):
        utm = pkg.build_utm_bundle(self.dist, "arm64")
        self.bind(utm, self.disk)
        manifest = self.run_manifest(self.compressed, self.ova, utm, self.exe)
        self.assertTrue(manifest["provenance_verified"])
        self.assertEqual(manifest["artifacts"][1]["source_image"]["sha256"], pkg.sha256_file(self.vmdk))
        self.assertEqual(manifest["artifacts"][0]["application"], self.app)
        statement = json.loads((self.dist / "PROVENANCE.intoto.jsonl").read_text())
        self.assertIn({"name": "SBOM.cdx.json", "digest": {"sha256": pkg.sha256_file(self.dist / "SBOM.cdx.json")}}, statement["subject"])
        self.assertEqual(statement["predicate"]["buildDefinition"]["externalParameters"]["artifact_provenance"],
                         manifest["artifacts"])

    def test_missing_empty_and_partial_inventory(self):
        for records in (None, {}, {self.exe.name: self.records[self.exe.name]}):
            self.builder["artifacts"] = records
            with self.assertRaises(RuntimeError):
                self.run_manifest(self.compressed, self.ova)
        with self.assertRaises(RuntimeError):
            self.run_manifest()

    def test_missing_file_or_digest(self):
        for field in ("size_bytes", "sha256"):
            value = self.records[self.exe.name].pop(field)
            with self.assertRaises(RuntimeError):
                self.run_manifest(self.exe)
            self.records[self.exe.name][field] = value
        self.disk.unlink()
        with self.assertRaises(RuntimeError):
            self.run_manifest(self.compressed)

    def test_changed_source_and_conversion(self):
        for p in (self.disk, self.ova, self.vmdk, self.compressed):
            old = p.read_bytes()
            p.write_bytes(b"x"*len(old))
            with self.assertRaises(RuntimeError):
                self.run_manifest(self.ova, self.compressed)
            p.write_bytes(old)
        self.bind(self.ova, self.disk)
        with self.assertRaises(RuntimeError):
            self.run_manifest(self.ova)
        (self.dist / pkg.RECEIPT).unlink()
        with self.assertRaises(RuntimeError):
            self.run_manifest(self.ova)

    def test_compressed_disk_must_match_raw_source(self):
        self.compressed.write_bytes(lzma.compress(b"unrelated"))
        self.records[self.compressed.name] = file_record(self.compressed)
        with self.assertRaisesRegex(RuntimeError, "SHA-256"):
            self.run_manifest(self.compressed)

    def test_zip_needs_matching_machine_configuration(self):
        for kind, disk, sub in (("utm", self.disk, "Data/"), ("vmwarevm", self.vmdk, "")):
            path = self.dist / f"FIDOnt-CTAP23-arm64.{kind}.zip"
            with zipfile.ZipFile(path, "w") as z:
                z.write(disk, path.stem + "/" + sub + disk.name)
            self.bind(path, disk)
            with self.assertRaisesRegex(RuntimeError, "layout"):
                self.run_manifest(path)
        self.import_guest = "other"
        with patch.object(pkg.subprocess, "run", side_effect=self.fake_ovftool), patch.object(pkg, "OVFTOOL", self.exe):
            vm, _ = pkg.build_vmware_and_ova(self.dist, "arm64")
        self.bind(vm, self.vmdk)
        self.assertTrue(self.run_manifest(vm)["provenance_verified"])
        for path, disk in [(pkg.build_utm_bundle(self.dist, "arm64"), self.disk), (vm, self.vmdk)]:
            with zipfile.ZipFile(path) as z:
                contents = [(n, z.read(n)) for n in z.namelist()]
            with zipfile.ZipFile(path, "w") as z:
                for n, data in contents:
                    if n.endswith((".vmx", ".plist")):
                        data = data.replace(disk.name.encode(), b"other.img")
                    z.writestr(n, data)
            self.bind(path, disk)
            with self.assertRaisesRegex(RuntimeError, "configuration"):
                self.run_manifest(path)

    def test_wrong_embedded_disk_even_with_matching_receipt(self):
        utm = self.dist / "FIDOnt-CTAP23-arm64.utm.zip"
        with zipfile.ZipFile(utm, "w") as z:
            z.writestr("FIDOnt-CTAP23-arm64.utm/Data/" + self.disk.name, b"other disk")
        self.bind(utm, self.disk)
        with self.assertRaisesRegex(RuntimeError, "SHA-256"):
            self.run_manifest(utm)

    def test_wrong_profile_even_if_builder_digest_matches(self):
        self.app["build"]["fndsa_self_check"] = False
        self.exe.write_bytes(b"FIDONT_BUILD_IDENTITY=" + json.dumps(self.app).encode() + b"\0")
        self.records[self.exe.name] = file_record(self.exe)
        with self.assertRaisesRegex(RuntimeError, "fndsa_self_check"):
            self.run_manifest(self.compressed)

    def test_development_manifest_cannot_claim_verification_or_sign(self):
        self.builder["artifacts"] = {}
        m = self.run_manifest(self.ova, allow_missing_provenance=True)
        self.assertFalse(m["provenance_verified"])
        self.assertFalse(m["artifacts"][0]["provenance_verified"])
        with self.assertRaises(RuntimeError):
            self.run_manifest(self.ova, allow_missing_provenance=True, sign_key=self.disk)

    def test_embedded_binary_digest_and_required_inputs(self):
        root = self.dist / "fidont-pi-bundle"
        (root / "pi-runner").mkdir(parents=True)
        (root / "bin").mkdir()
        fake = {"README.md": b"readme", "bin/fidont-vm": b"cli", "tools/configure.py": b"code"}
        fake.update({n: (ROOT / n).read_bytes() for n in source_files(ROOT) if n.startswith("metadata/")})
        mock = patch.object(pkg, "management_files", return_value=fake)
        mock.start()
        self.addCleanup(mock.stop)
        for name, data in fake.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_bytes(data)
        (root / "bin/fidont-vm").chmod(0o755)
        for name in source_files(ROOT):
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_bytes((ROOT / name).read_bytes())
        for name, content in self.vendor.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_bytes(content)
        (root / "bin/fidont-pi").write_bytes(self.exe.read_bytes())
        for arch in pkg.TARGETS:
            (root / f"bin/fidont-provision-store-linux-{arch}").write_bytes(self.helper(arch))
        for executable in (root / "bin").iterdir():
            executable.chmod(0o755)
        prov = {**self.source, "target_arch": "aarch64", "bundle_kind": "release",
                "prebuilt_binaries_verified": True, "application": self.app}
        archive = self.dist / "fidont-pi-bundle.tar.gz"

        def pack():
            prov["artifacts"] = bundle_inventory(root)
            (root / "BUILD_PROVENANCE.json").write_text(json.dumps(prov))
            with tarfile.open(archive, "w:gz") as tf:
                tf.add(root, arcname=root.name)
            return self.run_manifest(archive)

        with self.assertRaisesRegex(RuntimeError, "identity/digest"):
            pack()
        prov["fidont_pi_arm64_sha256"] = pkg.sha256_file(self.exe)
        with patch.object(pkg, "verify_builder", side_effect=RuntimeError("independent check")):
            with self.assertRaisesRegex(RuntimeError, "independent check"):
                pack()
        with self.assertRaises(RuntimeError):
            pack()  # Archive includes amd64 helper absent from independent records.
        amd = {**self.app, "build": {**self.app["build"], "target": pkg.TARGETS["amd64"]}}
        self.builder["applications"]["amd64"] = amd
        for name, content in (("fidont-pi-amd64", b"FIDONT_BUILD_IDENTITY=" + json.dumps(amd).encode() + bytes(1)),
                              ("fidont-provision-store-linux-amd64", self.helper("amd64"))):
            (self.dist / name).write_bytes(content)
            self.records[name] = file_record(self.dist / name)
        self.assertTrue(pack()["provenance_verified"])
        for name in ("pi-runner/local-notes.zip", "crypto_data_enterprise/local.key", "extra.txt"):
            extra = root / name
            extra.parent.mkdir(exist_ok=True)
            extra.write_bytes(b"unrelated")
            with self.assertRaisesRegex(RuntimeError, "Unexpected bundle files"):
                pack()
            extra.unlink()
        for executable in (root / "bin").iterdir():
            executable.chmod(0o644)
            with self.assertRaisesRegex(RuntimeError, "executable mode"):
                pack()
            executable.chmod(0o755)
        unit = root / "pi-runner/systemd/fidont-pi.service"
        original = unit.read_bytes()
        unit.unlink()
        with self.assertRaises(RuntimeError):
            pack()
        unit.write_bytes(b"changed")
        with self.assertRaises(RuntimeError):
            pack()
        unit.write_bytes(original)
        tool = root / "tools/configure.py"
        tool.unlink()
        with self.assertRaisesRegex(RuntimeError, "Incomplete management"):
            pack()
        tool.write_bytes(b"wrong")
        with self.assertRaises(RuntimeError):
            pack()
        tool.write_bytes(fake["tools/configure.py"])
        config = root / "pi-runner/.cargo/config.toml"
        config.write_bytes(b"changed")
        with self.assertRaisesRegex(RuntimeError, "dependencies differ"):
            pack()
        config.write_bytes(b"config")
        (root / "bin/fidont-provision-store-linux-arm64").write_bytes(self.helper("amd64"))
        with self.assertRaisesRegex(RuntimeError, "provisioning identity"):
            pack()
        (root / "pi-runner/src/main.rs").write_text("fn main() {}")
        with self.assertRaisesRegex(RuntimeError, "differ"):
            pack()
        (root / "pi-runner/Cargo.lock").unlink()
        with self.assertRaisesRegex(RuntimeError, "Incomplete"):
            pack()


if __name__ == "__main__":
    unittest.main()
