"""Validate public pins and optionally compare the private runner checkout."""
import argparse
import json
import os
from pathlib import Path
import re

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--pins-only", action="store_true",
                    help="Validate the public lock without a private checkout")
args = parser.parse_args()
pins = json.loads(Path(__file__).with_name("reference.lock.json").read_text())
for digest in (pins["reference_sha256"], pins["suite_content_sha256"],
               pins["node"]["arm64"], pins["node"]["amd64"]):
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise SystemExit("Invalid SHA-256 in reference.lock.json")
if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", pins["node_version"]):
    raise SystemExit("Invalid Node version in reference.lock.json")
if not args.pins_only:
    path = os.getenv("FIDONT_REFERENCE_DIR")
    if not path:
        parser.error("Set FIDONT_REFERENCE_DIR to the private conformance checkout")
    digest = (Path(path) / "headless/reference.sha256").read_text().strip()
    if digest != pins["reference_sha256"]:
        raise SystemExit("Conformance runner digest differs from the reviewed VM pin")
