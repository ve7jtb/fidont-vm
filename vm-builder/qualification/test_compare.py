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
            (root/"reference-build.json").write_text(json.dumps(dict(commit="base",dirty=False,
                        suite="suite",runner=pins["reference_sha256"])))
            shared = dict(opensk_commit="sk",source_sha256="src",vendor_sha256="vend",rust_toolchain="tc",source_dirty=False)
            prov = root/"BUILD_PROVENANCE.json"
            prov.write_text(json.dumps(dict(**shared,fidont_vm_commit="vm",artifacts={
                "fidont-pi-arm64":{"sha256":"daemon"},"fidont-ctap23-arm64.qcow2":{"sha256":"disk"}})))
            manifest.write_text(json.dumps(dict(**shared,image_sha256="disk",provenance_sha256=digest(prov),node_version=pins["node_version"],arch="arm64", reference="base", reference_dirty=False, fidont_commit="vm",
                suite_content_sha256=pins["suite_content_sha256"],
                files={"suite.json":"suite","node":pins["node"]["arm64"],"fidont-pi":"daemon","cases.txt": digest(INVENTORY), "reference.cjs":pins["reference_sha256"]})))
            pre = root/"preflight.json"
            pre.write_text(json.dumps(dict(session=session,daemon="daemon",access="full",total=0,
                                           pin_set=False,dashboard=True,commit="vm")))
            (root/"report.html").write_text("test")
            (root/"usb.log").write_text("unexpected=0\n")
            (root/"cleanup.log").write_text("daemon=stopped\ngadget=removed\nfunctionfs=unmounted\nstore=preserved\ntemporary=removed\n")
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
                result = dict(teardown=digest(root/"cleanup.log"),usb=digest(root/"usb.log"),mode="integrity",completed="2026-12-15T12:01:02.123Z",pcsc="not run",
                              dashboard=digest(root/"report.html"),preflight=digest(pre),session=session, payload=digest(manifest), rust=digest(rust),
                              reference=digest(path), cleanup=True, preserved=True)
                for status, edit in [("passed",{}),("failed",{}),("passed",dict(preserved=False)),
                                     ("passed",dict(cleanup=False)),("passed",dict(rust="bad")),
                                     ("passed",dict(mode="regression")),("passed",dict(completed="bad")),
                                     ("passed",dict(pcsc="passed")),("passed",dict(dashboard="bad")),
                                     ("passed",dict(preflight="bad")),("passed",dict(usb="bad"))]:
                    (root/"status").write_text(status)
                    (root/"result.json").write_text(json.dumps(result | edit))
                    args = (root,"arm64",manifest,session,"integrity")
                    if patch or edit or status!="passed":
                        with self.assertRaises(ValueError):
                            compare(*args)
                    else:
                        self.assertEqual(compare(*args),base["cases"])

            (root/"status").write_text("passed")
            path.write_text(json.dumps(ref))
            (root/"result.json").write_text(json.dumps(result | dict(reference=digest(path))))
            self.assertEqual(compare(*args), base["cases"])
            original = json.loads(manifest.read_text())
            for key, replacement in [("image_sha256","wrong"),("reference_dirty",True),
                                     ("node_version","different"),("opensk_commit","wrong")]:
                manifest.write_text(json.dumps(original | {key:replacement}))
                with self.assertRaisesRegex(ValueError, "provenance|checkout"):
                    compare(*args)
