"""Verify the archived regression dashboard and exercise negative controls on copies."""
import argparse
import base64
import json
import re
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from compare import compare, digest


def replay(directory, arch, manifest, session):
    cases = compare(directory, arch, manifest, session)
    download = verify_dashboard(directory, manifest, session)
    return controls(directory, arch, manifest, session, cases, download)


def verify_dashboard(directory, manifest, session):
    receipt = json.loads((directory/"result.json").read_text())
    if digest(directory/"report.html") != receipt.pop("dashboard"):
        raise ValueError("Dashboard content changed")
    html = (directory / "report.html").read_text()
    match = re.search(r'data:application/json;base64,([^"]+)"', html)
    if not match:
        raise ValueError("Dashboard download unavailable")
    download = json.loads(base64.b64decode(match.group(1), validate=True))
    if (download["session"] != session or download["status"] != "passed"
            or download["build"] != json.loads(manifest.read_text())
            or download["receipt"] != receipt
            or any(download[k] != receipt[k] for k in ("mode","completed","pcsc"))):
        raise ValueError("Dashboard and guest evidence differ")
    for name in ("rust", "reference", "rust-life", "reference-life", "original"):
        if download["reports"][name] != json.loads((directory / (name + ".json")).read_text()):
            raise ValueError("Dashboard runner mismatch")

    verify_visible(html, download, match.group(1))
    return download


def verify_visible(html, data, encoded):
    from html import escape
    build = data["build"]
    rows = ""
    for name in ("rust", "reference", "rust-life", "reference-life", "original"):
        item = data["reports"][name]
        cases = ([g["name"]+" "+case for g in item["groups"] for case in g["results"]]
                 if name == "original" else item["cases"])
        cells = [name, "Passed", str(len(cases)), ", ".join(cases),
                 ", ".join(map(str,item["elapsed_ms"]))]
        rows += "<tr>"+"".join("<td>"+escape(c,quote=False)+"</td>" for c in cells)+"</tr>"
    meta = data["reports"]["reference"]["metadata"]
    expected = f"""<!doctype html><meta charset="utf-8"><title>FIDOnt USB qualification</title>
<style>body{{font:16px system-ui;max-width:1060px;margin:5% auto;color:#183341}}td,th{{border-bottom:1px solid #ddd;text-align:left;padding:12px}}h1{{color:#096550}}</style>
<h1>Simulated USB · passed</h1><p>{build["arch"]} · regression · {data["completed"]}</p>
<p>FIDOnt {build["fidont_commit"]}<br>Conformance {build["reference"]}</p>
<table><tr><th>Runner</th><th>Result</th><th>Cases</th><th>HID and CCID checks</th><th>Time per case (ms)</th></tr>{rows}</table>
<p>Metadata · {meta["passed"]} passed · {len(meta["pending"])} pending · {len(meta["failed"])} failed</p>
<p>Optional PC/SC GetInfo · {data["pcsc"]}</p>
<p>Cleanup and state preservation · verified</p>
<a download="qualification.json" href="data:application/json;base64,{encoded}">Download JSON report</a>"""
    if html != expected:
        raise ValueError("Displayed report contradicts verified evidence")


def controls(directory, arch, manifest, session, cases, download):
    defects = {
        "missing snapshots": ("rust-life", {"snapshots":[]}),
        "installed access": ("preflight", {"access":"off"}),
        "installed binary": ("preflight", {"daemon":"0"*64}),
        "wrong mode": ("result", {"mode":"integrity"}),
        "wrong PCSC": ("result", {"pcsc":"failed"}),
        "invalid timestamp": ("result", {"completed":"invalid"}),
        "visible status": ("html", ("Simulated USB · passed","Simulated USB · failed")),
        "visible PCSC": ("html", ("GetInfo · "+download["pcsc"],"GetInfo · inconsistent")),
        "visible metadata": ("html", ("25 passed · 12 pending","37 passed · 0 pending")),
        "visible verdict": ("html", ("<td>Passed</td>","<td>Failed</td>")),
        "stale session": ("rust", {"session": str(uuid4())}),
        "wrong architecture": ("reference", {"platform": "other"}),
        "missing transport": ("rust", {"cases": cases[1:]}),
        "duplicate case": ("reference", {"cases": cases[:-1] + cases[:1]}),
        "wrong revision": ("reference", {"source": "0"*40}),
        "wrong pending IDs": ("reference", {"metadata":
            download["reports"]["reference"]["metadata"] | {"pending": ["P-2"]*12}}),
        "skipped lifecycle": ("rust-life", {"cases":[]}),
        "swapped lifecycle": ("reference-life", {"target":"rust"}),
        "missing original group": ("original", {"groups": download["reports"]["original"]["groups"][:-1]}),
        "failed cleanup": ("result", {"cleanup":False}),
        "changed store": ("result", {"preserved":False}),
        "wrong binary manifest": ("result", {"payload":"0"*64}),
        "invalid digest": ("result", {"reference":"0"*64}),
        "failed status": ("status", None)
    }
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        for defect, (name, fields) in defects.items():
            for path in directory.iterdir():
                if path.is_file():
                    shutil.copyfile(path, root / path.name)
            if name == "html":
                path = root/"report.html"
                path.write_text(path.read_text().replace(*fields,1))
                receipt = root/"result.json"
                receipt.write_text(json.dumps(json.loads(receipt.read_text()) | {"dashboard":digest(path)}))
            elif name == "status":
                (root / name).write_text("failed")
            else:
                path = root / (name + ".json")
                path.write_text(json.dumps(json.loads(path.read_text()) | fields))
                if name != "result":
                    # Recompute the checksum so a semantic defect must fail on its own.
                    receipt = json.loads((root/"result.json").read_text()) | {name: digest(path)}
                    (root / "result.json").write_text(json.dumps(receipt))
            try:
                compare(root, arch, manifest, session)
                verify_dashboard(root, manifest, session)
            except ValueError:
                continue
            raise AssertionError("Comparator accepted " + defect)
    return {"architecture":arch, "dashboard":"verified", "rejected":list(defects)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("arch", choices=["arm64", "amd64"])
    parser.add_argument("manifest", type=Path)
    parser.add_argument("session")
    print(json.dumps(replay(**vars(parser.parse_args())), indent=2))
