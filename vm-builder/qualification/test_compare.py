import json
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4
from compare import compare, digest, INVENTORY, PASSED, PENDING


class CompareTests(unittest.TestCase):
    def test_fail_closed(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            session = str(uuid4())
            (root/"session").write_text(session)
            manifest = root / "build.json"
            pins = json.loads(Path(__file__).with_name("reference.lock.json").read_text())
            manifest.write_text(json.dumps(dict(arch="arm64", reference="base",
                suite_content_sha256=pins["suite_content_sha256"],
                files={"cases.txt": digest(INVENTORY), "reference.cjs":pins["reference_sha256"]})))
            base = dict(mode="integrity", ok=True, cases=["info.hid","info.ccid"],
                        elapsed_ms=[1,2], session=session)
            rust = root / "rust.json"
            rust.write_text(json.dumps(dict(base, runner="rust", platform="aarch64")))
            meta = dict(passed=25, ids=PASSED, pending=PENDING, failed=[])
            ref = dict(base, runner="reference", source="base", platform="arm64", metadata=meta)
            for patch in [{}, {"ok": False}, {"platform": "x64"}, {"cases": []},
                          {"source":"other"}, {"session":str(uuid4())},
                          {"metadata":meta | dict(pending=["P-2"]*12)}]:
                path = root / "reference.json"
                path.write_text(json.dumps(ref | patch))
                result = dict(session=session, payload=digest(manifest), rust=digest(rust),
                              reference=digest(path), cleanup=True, preserved=True)
                for status, edit in [("passed",{}),("failed",{}),("passed",dict(preserved=False)),
                                     ("passed",dict(cleanup=False)),("passed",dict(rust="bad"))]:
                    (root/"status").write_text(status)
                    (root/"result.json").write_text(json.dumps(result | edit))
                    args = (root,"arm64",manifest,session,"integrity")
                    if patch or edit or status!="passed":
                        with self.assertRaises(ValueError):
                            compare(*args)
                    else:
                        self.assertEqual(compare(*args),base["cases"])
