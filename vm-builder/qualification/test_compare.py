import json
import tempfile
import unittest
from pathlib import Path
from compare import compare


class CompareTests(unittest.TestCase):
    def test_fail_closed(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            cases = ["info.hid", "info.ccid"]
            base = dict(mode="integrity", ok=True, cases=cases)
            (root / "rust.json").write_text(json.dumps(dict(base, runner="rust", platform="aarch64")))
            ref = dict(base, runner="reference", platform="arm64",
                       metadata=dict(passed=25, pending=list(range(12)), failed=[]))
            for patch in [{}, {"ok": False}, {"platform": "x64"}, {"cases": cases[:1]},
                          {"cases": cases * 2}, {"metadata": dict(passed=0, pending=[], failed=["P-2"])}]:
                (root / "reference.json").write_text(json.dumps(ref | patch))
                if patch:
                    with self.assertRaises(ValueError):
                        compare(root, "arm64", "integrity")
                else:
                    self.assertEqual(compare(root, "arm64", "integrity"), cases)
                    with self.assertRaises(ValueError):
                        compare(root, "arm64")
