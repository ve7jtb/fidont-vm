"""Check reports against an independently retained payload manifest and session."""
import argparse
from datetime import datetime
import hashlib
import json
from pathlib import Path
from uuid import UUID

INVENTORY = Path(__file__).resolve().parents[2] / "pi-runner/src/bin/qualification/cases.txt"
RULES = json.loads(Path(__file__).with_name("expectations.json").read_text())
PASSED = [f"P-{i}" for i in RULES["passed"]]
PENDING = [f"P-{i}" for i in RULES["pending"]]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compare_ccid(directory, runner_count):
    """Check a disposable probe's CCID trace. The runner covers the final batch."""
    import re

    stages = {name: [] for name in ("opensk", "applet", "helper", "runner")}
    for filename, allowed in (("daemon.hashes", ("opensk", "applet")),
                              ("helper.hashes", ("helper", "runner"))):
        for line in (directory / filename).read_text().splitlines():
            match = re.fullmatch(
                r"ccid-digest (\w+) ([12]) ([a-f0-9]{64}) ([a-f0-9]{64}) ([0-9]+)", line)
            if not match or match[1] not in allowed:
                raise ValueError(f"Invalid digest record in {filename}")
            stages[match[1]].append(match.groups()[1:])
    reference = stages["opensk"]
    if not reference or not 0 < runner_count <= len(reference):
        raise ValueError("Incomplete CCID evidence")
    for stage in ("applet", "helper", "runner"):
        expected = reference[-runner_count:] if stage == "runner" else reference
        if stages[stage] != expected:
            raise ValueError(f"CCID trace mismatch at {stage}")
    return {"exchanges": len(reference), "runner": runner_count}


def compare(directory, arch, manifest, session, mode="regression"):
    if str(UUID(session)) != session or (directory / "status").read_text().strip() != "passed":
        raise ValueError("Incomplete qualification")
    build = json.loads(manifest.read_text())
    pins = json.loads(Path(__file__).with_name("reference.lock.json").read_text())
    if (build["files"]["reference.cjs"] != pins["reference_sha256"]
            or build["suite_content_sha256"] != pins["suite_content_sha256"]):
        raise ValueError("Unreviewed reference bundle")
    reference = json.loads((manifest.parent/"reference-build.json").read_text())
    if reference != dict(commit=build["reference"],dirty=build["reference_dirty"],
                         suite=build["files"]["suite.json"],runner=build["files"]["reference.cjs"]):
        raise ValueError("Reference checkout or bundle mismatch")
    provenance = manifest.parent/"BUILD_PROVENANCE.json"
    prov = json.loads(provenance.read_text())
    if (digest(provenance) != build["provenance_sha256"]
            or build["image_sha256"] != prov["artifacts"][f"fidont-ctap23-{arch}.qcow2"]["sha256"]
            or build["files"]["fidont-pi"] != prov["artifacts"]["fidont-pi-"+arch]["sha256"]
            or build["files"]["node"] != pins["node"][arch] or build["node_version"] != pins["node_version"]
            or build["fidont_commit"] != prov["fidont_vm_commit"]
            or any(build[k] != prov[k] for k in ("opensk_commit","source_sha256","vendor_sha256","rust_toolchain","source_dirty"))):
        raise ValueError("Qualification provenance mismatch")
    result = json.loads((directory / "result.json").read_text())
    if (result.get("session") != session or result.get("cleanup") is not True
            or result.get("preserved") is not True or result["payload"] != digest(manifest)
            or build["arch"] != arch or build["files"]["cases.txt"] != digest(INVENTORY)):
        raise ValueError("Fixture or build mismatch")
    if (directory / "session").read_text().strip() != session:
        raise ValueError("Session file mismatch")
    datetime.strptime(result.get("completed",""), "%Y-%m-%dT%H:%M:%S.%fZ")
    log = directory/"pcsc.log"
    pcsc = log.is_file()
    if (result.get("mode") != mode or result.get("pcsc") != ("passed" if pcsc else "not run")
            or result.get("pcsc_sha256") != (digest(log) if pcsc else None)
            or (pcsc and "AuthenticatorGetInfo OK" not in log.read_text())
            or result.get("dashboard") != digest(directory/"report.html")):
        raise ValueError("Invalid dashboard receipt")
    cleanup = directory/"cleanup.log"
    if (result.get("teardown") != digest(cleanup) or cleanup.read_text().splitlines() !=
            RULES["cleanup"]):
        raise ValueError("Incomplete cleanup")
    usb = directory/"usb.log"
    if result.get("usb") != digest(usb) or usb.read_text().splitlines()[-1:] != ["unexpected=0"]:
        raise ValueError("USB teardown diagnostics mismatch")
    preflight = directory / "preflight.json"
    if (result.get("preflight") != digest(preflight) or json.loads(preflight.read_text()) != dict(
            session=session, daemon=build["files"]["fidont-pi"], access="full", total=0,
            pin_set=False, dashboard=True, commit=build["fidont_commit"])):
        raise ValueError("Installed VM preflight mismatch")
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
                groups = RULES["groups"]
                if item["groups"] != [dict(name=g,results=["P-1","P-2","P-3"] if i==0 else ["P-1"])
                                      for i,g in enumerate(groups)]:
                    raise ValueError("Missing original conformance cases")
            elif item["target"] != name[:-5] or item["cases"] != ["resident.pin.management.reset"]:
                raise ValueError("Missing lifecycle checks")
            else:
                points = item.get("snapshots", [])
                labels = RULES["labels"]
                if ([p["label"] for p in points] != labels or any(
                        p["clientPin"] is not (p["label"] in ("pin-set","pin-changed","deleted"))
                        or p["filtered"] is not (p["label"] == "filtered")
                        or type(p["capacity"]) is not int or p["capacity"] < 0 for p in points)):
                    raise ValueError("Incomplete dynamic GetInfo coverage")
    return expected


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("arch", choices=["arm64", "amd64"])
    parser.add_argument("manifest", type=Path)
    parser.add_argument("session")
    parser.add_argument("--mode", choices=["integrity", "regression"], default="regression")
    print(json.dumps(compare(**vars(parser.parse_args()))))
