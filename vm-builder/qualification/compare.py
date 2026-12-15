"""Check reports against an independently retained payload manifest and session."""
import argparse
import hashlib
import json
from pathlib import Path
from uuid import UUID

INVENTORY = Path(__file__).resolve().parents[2] / "pi-runner/src/bin/qualification/cases.txt"
PASSED = [f"P-{i}" for i in (1,2,3,4,6,7,8,11,13,14,15,16,19,22,24,25,26,27,29,31,32,33,34,35,36)]
PENDING = [f"P-{i}" for i in (5,17,18,20,28,37,38,39,40,41,42,43)]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compare(directory, arch, manifest, session, mode="regression"):
    if str(UUID(session)) != session or (directory / "status").read_text().strip() != "passed":
        raise ValueError("Incomplete qualification")
    build = json.loads(manifest.read_text())
    pins = json.loads(Path(__file__).with_name("reference.lock.json").read_text())
    if (build["files"]["reference.cjs"] != pins["reference_sha256"]
            or build["suite_content_sha256"] != pins["suite_content_sha256"]):
        raise ValueError("Unreviewed reference bundle")
    result = json.loads((directory / "result.json").read_text())
    if (result.get("session") != session or result.get("cleanup") is not True
            or result.get("preserved") is not True or result["payload"] != digest(manifest)
            or build["arch"] != arch or build["files"]["cases.txt"] != digest(INVENTORY)):
        raise ValueError("Fixture or build mismatch")
    if (directory / "session").read_text().strip() != session:
        raise ValueError("Session file mismatch")
    expected = []
    for line in INVENTORY.read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        name, level, source, outcome = line.split()
        if level not in {"integrity", "regression"}:
            raise ValueError("Invalid mode")
        if level == "integrity" or mode == "regression":
            expected.append(name)
    required = ["info.hid", "info.ccid"]
    if mode == "regression":
        for alg in (-7, -59, -60):
            required.extend([f"cross.hid.ccid.{alg}", f"cross.ccid.hid.{alg}"])
    if expected != required:
        raise ValueError("Invalid inventory")
    native, reference = {"arm64": ("aarch64", "arm64"), "amd64": ("x86_64", "x64")}[arch]
    for runner, platform in (("rust", native), ("reference", reference)):
        path = directory / (runner + ".json")
        report = json.loads(path.read_text())
        times = report["elapsed_ms"]
        if (digest(path) != result[runner] or report["session"] != session or
                report["ok"] is not True or report["runner"] != runner or report["mode"] != mode
                or report["platform"] != platform or report["cases"] != expected
                or len(times) != len(expected) or any(type(t) is not int or t < 0 for t in times)):
            raise ValueError(f"{runner} failed, incomplete or wrong platform")
        if runner == "reference":
            if report["source"] != build["reference"] or report["metadata"] != dict(
                    passed=len(PASSED), ids=PASSED, pending=PENDING, failed=[]):
                raise ValueError("Source or metadata regression")
    if mode == "regression":
        for name in ("rust-life","reference-life","original"):
            path = directory / (name + ".json")
            item = json.loads(path.read_text())
            if (result[name] != digest(path) or item["session"] != session or item["ok"] is not True
                    or item["source"] != build["reference"] or item["platform"] != reference):
                raise ValueError("Incomplete supplemental report")
            if (item["runner"] != "reference" or
                    item["mode"] != ("original" if name == "original" else "lifecycle")
                    or len(item["elapsed_ms"]) != (7 if name == "original" else 1)
                    or any(type(t) is not int or t < 0 for t in item["elapsed_ms"])):
                raise ValueError("Invalid supplemental coverage")
            if name == "original":
                groups = ["Authr-Generic-1","Authr-ClientPin1-KeyAgreement","Authr-ClientPin2-KeyAgreement",
                          "Authr-MakeCred-Req-1","Authr-GetAssertion-Req-1"]
                if item["groups"] != [dict(name=g,results=["P-1","P-2","P-3"] if i==0 else ["P-1"])
                                      for i,g in enumerate(groups)]:
                    raise ValueError("Missing original conformance cases")
            elif item["target"] != name[:-5] or item["cases"] != ["resident.pin.management.reset"]:
                raise ValueError("Missing lifecycle checks")
    return expected


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("arch", choices=["arm64", "amd64"])
    parser.add_argument("manifest", type=Path)
    parser.add_argument("session")
    parser.add_argument("--mode", choices=["integrity", "regression"], default="regression")
    print(json.dumps(compare(**vars(parser.parse_args()))))
