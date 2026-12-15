"""No privileged operations. Exercise early failures with a mock service manager."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

HERE = Path(__file__).resolve().parent


class Preflight(unittest.TestCase):
    def test_rejected_before_stop(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for cmd, body in {
                "systemctl": 'touch "$LOG"; exit 1',
                "findmnt": 'echo WRONG-DISK',
                "ls": 'echo lo',
            }.items():
                path = root / cmd
                path.write_text("#!/bin/sh\n" + body + "\n")
                path.chmod(0o700)
            marker = root / "stopped"
            env = dict(os.environ, PATH=d + os.pathsep + os.environ["PATH"], LOG=str(marker))
            for mode, session in [("regression", str(uuid4())), ("invalid", str(uuid4())),
                                  ("integrity", "invalid")]:
                result = subprocess.run(["bash", HERE / "fixture.sh", mode, session], env=env)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(marker.exists())

    def test_payload_rejects_wrong_architecture(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for file in ("factory.bin", "reference.cjs", "suite.json"):
                (root / file).write_text("fixture")
            fake = root / "fake"
            fake.write_bytes(b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\x00")
            disk = root / "invalid.ext4"
            result = subprocess.run(["bash", HERE / "payload.sh", "arm64", fake,
                fake, root, disk, root / "factory.bin", "/usr/bin/true", "/bin/sh"],
                capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"ELF architecture", result.stderr)
            self.assertFalse(disk.exists())
