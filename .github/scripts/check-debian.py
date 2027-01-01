"""Check released guest source versions against fixed Trixie advisories."""
import json
import sys
from urllib.request import urlopen
from debian.debian_support import Version

with open(sys.argv[1]) as stream:
    components = json.load(stream)["components"]
installed = set()
for component in components:
    if not component.get("purl", "").startswith("pkg:deb/debian/"):
        continue
    props = {p["name"]: p["value"] for p in component["properties"]}
    guest = props["fidont:guest"]
    installed.add((guest, props["debian:source"], props["debian:source-version"]))
    if component["name"].startswith("linux-image-") and "+deb13-" in component["name"]:
        installed.add((guest, "linux", component["version"]))
if {g for g, n, v in installed if n == "linux"} != {"arm64", "amd64"}:
    sys.exit("Missing one or both guest kernel inventories")
with urlopen("https://security-tracker.debian.org/tracker/data/json", timeout=120) as stream:
    tracker = json.load(stream)
updates = set()
for guest, name, version in sorted(installed):
    for issue, item in tracker.get(name, {}).items():
        fixed = item["releases"].get("trixie", {}).get("fixed_version")
        if fixed and fixed != "0" and Version(version) < Version(fixed):
            updates.add((guest, name, version, fixed, issue))
for row in sorted(updates):
    print(*row)
print(f"{len(installed)} guest source/version records; {len(updates)} fixed advisory matches")
sys.exit(bool(updates))
