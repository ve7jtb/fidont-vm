"""Exercise the builder's retention hook with disposable VM files."""
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import retain_builds as retention


class Retention(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.root = self.home / "fidont-builds"
        self.installed = self.home / "deployed"
        changes = [patch.dict(os.environ, HOME=str(self.home)),
                   patch.object(retention, "INSTALLED", self.installed)]
        for change in changes:
            change.start()
            self.addCleanup(change.stop)
        for name in ("inputs", "cache", "runs"):
            (self.root / name).mkdir(parents=True)
        self.keep = [self.root / "cache/object", self.root / "inputs/source.tar.gz",
                     self.home / "store.bin", self.home / "rollback"]
        for path in self.keep:
            path.write_bytes(b"preserve")

    def make(self, number, complete=True):
        run = self.root / "runs" / f"20261217T0000{number:02}Z-abcdef"
        for name in ("out", "base", "source"):
            (run / name).mkdir(parents=True)
        for name in ("source.tar.gz", "source/main.rs", "out/fidont-pi-arm64"):
            (run / name).write_text(str(number))
        data = {"artifacts": {}, "base_images": {},
                "source_archive_sha256": retention.digest(run / "source.tar.gz")}
        for arch in retention.ARCHES:
            for name in (f"fidont-pi-{arch}", f"fidont-provision-store-linux-{arch}",
                         *retention.image_names(arch)):
                p = run / "out" / name
                p.write_bytes(str(number).encode() if name.startswith("fidont-pi-") else b"image")
                data["artifacts"][name] = {"sha256": retention.digest(p), "size_bytes": p.stat().st_size}
            p = run / "base" / retention.image_names(arch)[0]
            p.write_bytes(b"seed")
            shutil.copy(p, self.root / "inputs" / p.name)
            data["base_images"][arch] = {"base_image_sha256": retention.digest(p)}
        (run / "out/BUILD_PROVENANCE.json").write_text(json.dumps(data))
        if complete:
            retention.retire(run)
        return run

    def test_rotation(self):
        first = self.make(1)
        failed = self.make(2, False)
        second = self.make(3)
        disk = "out/fidont-ctap23-arm64.qcow2"
        self.assertTrue((first / disk).exists())
        third = self.make(4)
        self.assertFalse((first / disk).exists())
        self.assertEqual(len(list((first / "out").iterdir())), 5)
        self.assertFalse(list((first / "base").iterdir()))
        for name in ("source.tar.gz", "source/main.rs", "out/fidont-pi-arm64"):
            self.assertEqual((first / name).read_text(), "1")
        for run in (failed, second, third):
            self.assertTrue((run / disk).is_file())
        for path in self.keep:
            self.assertEqual(path.read_bytes(), b"preserve")

    def test_protections(self):
        disk = "out/fidont-ctap23-arm64.qcow2"
        (self.make(1) / "KEEP").touch()
        shutil.copy(self.make(2) / "out/fidont-pi-arm64", self.installed)
        (self.make(3) / disk).write_bytes(b"changed")
        link = self.make(4) / disk
        link.unlink()
        link.symlink_to(self.keep[2])
        backing = self.make(5) / disk
        raw = os.fsencode(backing)
        (self.root / "runs/overlay.qcow2").write_bytes(b"QFI\xfb" + struct.pack(">IQI", 3, 20, len(raw)) + raw)
        (self.make(6) / "out/BUILD_PROVENANCE.json").write_text("{}")
        self.make(7)
        self.make(8)
        self.assertEqual(len(list(self.root.glob("runs/*/out/fidont-ctap23-amd64.vmdk"))), 8)
        self.assertEqual(self.keep[2].read_bytes(), b"preserve")

    def test_backing_outside_runs_and_external_lease(self):
        disk = "out/fidont-ctap23-arm64.qcow2"
        base = self.make(1)
        overlay = self.root / "inputs/external.qcow2"
        raw = os.fsencode(base / disk)
        overlay.write_bytes(b"QFI\xfb" + struct.pack(">IQI", 3, 20, len(raw)) + raw)
        leased = self.make(2)
        external = self.home / "elsewhere.disk"
        external.touch()
        (leased / ".overlay-test").write_text(str(external))
        self.make(3)
        self.make(4)
        for run in (base, leased):
            self.assertTrue((run / disk).exists())
        overlay.unlink()
        external.unlink()
        self.make(5)
        for run in (base, leased):
            self.assertFalse((run / disk).exists())

    def test_fallback_must_be_complete_and_receipt_time_does_not_order(self):
        good = self.make(1)
        corrupt = self.make(2)
        (corrupt / "out/fidont-ctap23-arm64.qcow2").write_text("wrong")
        missing = self.make(3)
        (missing / "out/fidont-pi-arm64").unlink()
        newest = self.make(4)
        report = json.loads((newest / "retention.json").read_text())
        self.assertEqual(report["fallback"], good.name)
        self.assertEqual(set(report["errors"]), {corrupt.name, missing.name})
        self.assertTrue((good / retention.RECEIPT).exists())
        os.utime(good / retention.RECEIPT, (2100000000, 2100000000))
        self.make(5)
        self.assertTrue((good / retention.RETIRED).exists())
        self.assertTrue((newest / retention.RECEIPT).exists())

    def test_base_must_be_independent(self):
        for mode in ("symlink", "hardlink"):
            old = self.make(1 if mode == "symlink" else 4)
            self.make(2 if mode == "symlink" else 5)
            current = self.make(3 if mode == "symlink" else 6, False)
            base = old / "base/fidont-ctap23-arm64.qcow2"
            seed = self.root / "inputs" / base.name
            seed.unlink()
            if mode == "symlink":
                seed.symlink_to(base)
            else:
                os.link(base, seed)
            retention.retire(current)
            self.assertTrue(base.exists())
            self.assertEqual(seed.read_bytes(), b"seed")
            seed.unlink()
            seed.write_bytes(b"seed")

    def test_interrupted_cleanup_revalidates_and_resumes(self):
        old = self.make(1)
        self.make(2)
        current = self.make(3, False)
        disk = old / "out/fidont-ctap23-arm64.vmdk"
        unlink = Path.unlink

        def interrupt(path):
            if path == disk:
                raise OSError("simulated interruption")
            unlink(path)

        with patch.object(Path, "unlink", interrupt):
            result = retention.retire(current)
        self.assertEqual(result["files_removed"], 1)
        self.assertIn(old.name, result["errors"])
        self.assertTrue((old / retention.PENDING).exists())
        saved = disk.read_bytes()
        disk.write_bytes(b"changed")
        self.make(4)
        self.assertEqual(disk.read_bytes(), b"changed")
        disk.write_bytes(saved)
        final = self.make(5)
        self.assertTrue((old / retention.RETIRED).exists())
        self.assertIn(old.name, json.loads((final / "retention.json").read_text())["retired"])
        self.assertEqual(len(list((old / "out").iterdir())), 5)
        self.assertFalse(list((old / "base").iterdir()))

    def test_qualification_lock_and_late_keep(self):
        old = self.make(1)
        other = self.make(2)
        self.make(3, False)
        with retention.locked(old, False):
            self.make(4)
        self.assertTrue((old / retention.RECEIPT).exists())
        original = retention.digest

        def pin(path):
            if path == other / "out/fidont-ctap23-arm64.qcow2":
                (other / "KEEP").touch()
            return original(path)

        with patch.object(retention, "digest", pin):
            self.make(5)
        self.assertTrue((other / retention.RECEIPT).exists())
        self.assertTrue((old / retention.RETIRED).exists())

    def test_completed_session_releases_marker_only_on_success(self):
        script = Path(__file__).with_name("qualify-touchly2.sh").read_text()
        block = script[script.index(' if (( result == 0 )); then\n   mv'):script.index(' if (( result == 0 )); then echo')]
        run = self.make(1)
        state = run / "teststate"
        state.mkdir()
        active = run / "active-test"
        active.write_text(str(state))
        for status in (1, 0):
            subprocess.run(["bash", "-ec", block], check=True,
                           env=dict(os.environ, run=str(run), state=str(state), result=str(status)))
            self.assertEqual(active.exists(), bool(status))
        self.assertEqual((state / "restored").read_text(), str(state))
        self.make(2)
        self.make(3)
        self.assertTrue((run / retention.RETIRED).exists())

    def test_deployment_identity_and_preflight(self):
        a = self.make(1)
        b = self.make(2, False)
        binary = "out/fidont-pi-arm64"
        shutil.copy(a / binary, self.installed)
        shutil.copy(a / binary, b / binary)
        manifest = b / "out/BUILD_PROVENANCE.json"
        data = json.loads(manifest.read_text())
        data["artifacts"]["fidont-pi-arm64"]["sha256"] = retention.digest(self.installed)
        manifest.write_text(json.dumps(data))
        retention.retire(b)
        retention.record_install(a)
        self.make(3)
        self.make(4)
        self.assertTrue((a / retention.RECEIPT).exists())
        self.assertTrue((b / retention.RETIRED).exists())
        script = Path(__file__).with_name("build-touchly2.sh").read_text()
        self.assertLess(script.index("<<'SPACE'"), script.index("run=$(mktemp"))
        code = script.split("<<'SPACE'\n")[1].split("\nSPACE")[0]
        result = subprocess.run(["python3", "-c", code, str(self.root)], capture_output=True,
                                env=dict(os.environ, FIDONT_MIN_FREE_GIB="999999", FIDONT_WARN_FREE_GIB="999999"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"Insufficient VM build space", result.stderr)

    def test_bad_candidate_does_not_block_others(self):
        bad = self.make(1)
        good = self.make(2)
        (bad / "KEEP").touch()
        self.make(3)
        (bad / "KEEP").unlink()
        (bad / "out/fidont-pi-arm64").unlink()
        result = self.make(4)
        report = json.loads((result / "retention.json").read_text())
        self.assertIn(bad.name, report["errors"])
        self.assertIn(good.name, report["retired"])
        self.assertGreater(report["free_bytes"], 0)
        self.assertEqual(report["files_removed"], 10)

    def test_mac_utm_build_only(self):
        script = Path(__file__).with_name("build-touchly2.sh")
        for flags in (["--mac-utm", "--deploy"], ["--deploy", "--mac-utm"],
                      ["--allow-unverified-base", "--mac-utm"]):
            with self.subTest(flags=flags):
                result = subprocess.run(["bash", script, *flags, "source.tar.gz"],
                                        capture_output=True)
                self.assertEqual(result.returncode, 2)
                self.assertIn(b"require verified inputs and cannot deploy", result.stderr)

    def test_hook_runs_only_after_success(self):
        script = Path(__file__).with_name("build-touchly2.sh").read_text()
        hook = script[script.index("install_flag=()"):]
        self.assertLess(script.index("verify_outputs(Path("), script.index(hook))
        self.assertLess(hook.index("deploy_candidate "), hook.index("retain_builds.py"))
        for image, keep, deploy, rc in [("true","false","true",1), ("false","false","false",0),
                                        ("true","true","false",0), ("true","false","false",0)]:
            check = self.home / "called"
            prefix = """
set -e
source(){ :; }
lock_deployment(){ :; }
deploy_candidate(){ return 1; }
python3(){ touch "$HOME/called"; }
"""
            result = subprocess.run(["bash","-c",prefix+hook], env=dict(os.environ, images=image,
                                    keep_intermediates=keep, deploy=deploy), capture_output=True)
            self.assertEqual(result.returncode, rc)
            self.assertEqual(check.exists(), image=="true" and keep=="false" and rc==0)


if __name__ == "__main__":
    unittest.main()
