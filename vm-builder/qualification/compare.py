"""Validate the two independently produced qualification reports against the case list."""
import argparse
import json
from pathlib import Path

INVENTORY = Path(__file__).resolve().parents[2] / "pi-runner/src/bin/qualification/cases.txt"


def compare(directory, arch, mode="regression"):
    expected = []
    for line in INVENTORY.read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        name, level, _, _ = line.split()
        if level == "integrity" or mode == "regression":
            expected.append(name)
    if len(expected) != len(set(expected)) or len(expected) != (8 if mode == "regression" else 2):
        raise ValueError("Invalid qualification inventory")
    for runner, platform in zip(("rust", "reference"), {"arm64": ("aarch64", "arm64"),
                                                       "amd64": ("x86_64", "x64")}[arch]):
        report = json.loads((directory / (runner + ".json")).read_text())
        if (report["ok"] is not True or report["runner"] != runner or report["mode"] != mode
                or report["platform"] != platform or report["cases"] != expected):
            raise ValueError(f"{runner} failed, incomplete or wrong platform")
        if runner == "reference":
            meta = report["metadata"]
            if meta["failed"] or meta["passed"] < 25 or meta["passed"] + len(meta["pending"]) != 37:
                raise ValueError("Metadata regression")
    return expected


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("arch", choices=["arm64", "amd64"])
    parser.add_argument("--mode", choices=["integrity", "regression"], default="regression")
    args = parser.parse_args()
    print(json.dumps(compare(args.directory, args.arch, args.mode)))
