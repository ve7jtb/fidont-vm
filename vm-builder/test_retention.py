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
        data = {"artifacts": {}, "base_images": {}}
        for arch in retention.ARCHES:
            for name in retention.image_names(arch):
                p = run / "out" / name
                p.write_bytes(b"image")
                data["artifacts"][name] = {"sha256": retention.digest(p)}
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
        self.assertEqual(len(list((first / "out").iterdir())), 2)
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

    def test_hook_runs_only_after_success(self):
        script = Path(__file__).with_name("build-touchly2.sh").read_text()
        hook = script[script.index("if $deploy; then"):]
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
