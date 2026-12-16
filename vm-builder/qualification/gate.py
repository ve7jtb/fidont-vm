"""Host-side two-architecture acceptance. Release mode requires exact clean inputs."""
import argparse
import json
import re
from pathlib import Path
from uuid import UUID
from compare import digest
from replay import replay


def require_clean(build, vm, reference):
    for key, dirty, expected in (("fidont_commit","source_dirty",vm),
                                 ("reference","reference_dirty",reference)):
        if (not re.fullmatch("[0-9a-f]{40}", expected or "")
                or build[key] != expected or build[dirty] is not False):
            raise ValueError(f"Release requires a clean, pinned {key}")


def verify_reboot(before, after):
    records = before["records"]
    if (str(UUID(before["boot"])) != before["boot"] or str(UUID(after["boot"])) != after["boot"]
            or before["boot"] == after["boot"] or records != after["records"]
            or [r["alg"] for r in records] != [-7,-59,-60]
            or len({r["id"] for r in records}) != 3
            or len({r["user"] for r in records}) != 3
            or [r["domain"] for r in records] != ["boot.fidont.test"]*2+["other.fidont.test"]
            or any(not re.fullmatch(r"(?:[a-f0-9]{2})+",r[k]) for r in records for k in ("key","user","id"))):
        raise ValueError("Missing reboot or changed credential set")


def gate(root, profile, vm=None, reference=None, provenance=None):
    if profile not in ("development", "release"):
        raise ValueError("Unknown profile")
    result = {"profile":profile, "guests":{}}
    prov = root/"BUILD_PROVENANCE.json"
    if provenance and digest(prov) != digest(provenance):
        raise ValueError("Distribution manifest differs from tested build")
    sessions = set()
    for arch in ("arm64","amd64"):
        manifest = root/(arch+".json")
        build = json.loads(manifest.read_text())
        if profile == "release":
            require_clean(build, vm, reference)
        session = (root/(arch+".session")).read_text().strip()
        if session in sessions:
            raise ValueError("Guest sessions must be distinct")
        sessions.add(session)
        reports = root/(arch+"-evidence")
        boots = [json.loads((reports/(phase+".json")).read_text()) for phase in ("boot-save","boot-check")]
        verify_reboot(*boots)
        if digest(root/(arch+".public")) != digest(reports/"boot-save.json"):
            raise ValueError("Host registration evidence mismatch")
        for boot,stage,name in zip(boots,("first","second"),("boot-save","boot-check")):
            if (boot["platform"] != {"arm64":"arm64","amd64":"x64"}[arch]
                    or boot["runner"] != "reference" or boot["boot"] != (root/f"{arch}.{stage}").read_text().strip() or boot["ok"] is not True
                    or boot["session"] != session or boot["mode"] != name or boot["source"] != build["reference"]):
                raise ValueError("Invalid reboot evidence")
        verified = replay(reports,arch,manifest,session)
        result["guests"][arch] = dict(session=session, boots=[b["boot"] for b in boots],
            before=digest(reports/"boot-save.json"),after=digest(reports/"boot-check.json"),image=build["image_sha256"],
            daemon=build["files"]["fidont-pi"], native=build["files"]["fidont-test"],
            runner=build["files"]["reference.cjs"], manifest=digest(manifest),
            receipt=digest(reports/"result.json"), controls=len(verified["rejected"]))
    result.update(vm=build["fidont_commit"],reference=build["reference"],provenance=digest(prov))
    return result


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("root",type=Path)
    p.add_argument("--profile",choices=["development","release"],required=True)
    p.add_argument("--vm")
    p.add_argument("--reference")
    p.add_argument("--provenance",type=Path)
    print(json.dumps(gate(**vars(p.parse_args())),indent=2))
