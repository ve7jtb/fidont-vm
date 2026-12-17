"""Retire verified VM disk copies under the persistent builder lock."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys

INSTALLED = Path("/usr/local/bin/fidont-pi")
RECEIPT = ".verified-vm"
RUN = re.compile(r"\d{8}T\d{6}Z-[A-Za-z0-9]{6}")
ARCHES = ("arm64", "amd64")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def regular(path):
    return path.resolve() == path and stat.S_ISREG(path.lstat().st_mode)


def image_names(arch):
    name = f"fidont-ctap23-{arch}"
    return (name + ".qcow2", name + ".vmdk", name + "-stream.vmdk",
            f"FIDOnt-CTAP23-{arch}.qcow2.xz")


def inventory(run):
    """Never use a manifest entry as a path."""
    manifest = run / "out/BUILD_PROVENANCE.json"
    if not regular(manifest):
        raise ValueError("invalid manifest")
    raw = manifest.read_bytes()
    data = json.loads(raw)
    files = {}
    for arch in ARCHES:
        for name in image_names(arch):
            files[run / "out" / name] = data["artifacts"][name]["sha256"]
        files[run / "base" / image_names(arch)[0]] = data["base_images"][arch]["base_image_sha256"]
    return hashlib.sha256(raw).hexdigest(), files


def references(root):
    """Keep linked disks and backing files of local qualification overlays."""
    protected = set()
    for path in (root / 'runs').rglob('*'):
        if path.is_symlink():
            protected.add(path.resolve())
        elif path.suffix == ".qcow2" and path.is_file():
            with path.open("rb") as stream:
                header = stream.read(20)
                if header[:4] == b"QFI\xfb":
                    offset, size = struct.unpack(">QI", header[8:])
                    if offset and size:
                        if size > 4096:
                            raise ValueError("invalid backing path")
                        stream.seek(offset)
                        protected.add((path.parent / os.fsdecode(stream.read(size))).resolve())
    for fd in Path("/proc").glob("[0-9]*/fd/*"):
        try:
            protected.add(Path(os.readlink(fd)))
        except OSError:
            continue
    for device in Path("/sys/block").glob("loop*/loop/backing_file"):
        protected.add(Path(device.read_text().strip()))
    return protected


def retire(current):
    runs = Path.home() / "fidont-builds/runs"
    if (runs.resolve() != runs or current.parent != runs or
            current.resolve() != current or not RUN.fullmatch(current.name)):
        raise ValueError("unexpected run directory")
    fingerprint, _ = inventory(current)
    # The caller has verified all outputs and completed any requested deployment.
    with (current / RECEIPT).open("x") as receipt:
        receipt.write(fingerprint)
    earlier = []
    for run in runs.iterdir():
        if run == current or not RUN.fullmatch(run.name) or run.is_symlink() or not run.is_dir():
            continue
        marker = run / RECEIPT
        if not marker.exists() or not regular(marker):
            continue
        try:
            fingerprint, files = inventory(run)
            if marker.read_text() == fingerprint and all(regular(p) for p in files):
                earlier.append((marker.stat().st_mtime_ns, run, files))
        except (OSError, ValueError, KeyError, TypeError) as error:
            print(f"Retaining {run.name}: {error}", file=sys.stderr)
    # Keep the newest previous complete VM set as well as this build.
    expired = sorted(earlier, reverse=True)[1:]
    if not expired:
        print("VM retention: no older eligible disk sets")
        return
    protected = references(runs.parent)
    installed = digest(INSTALLED) if INSTALLED.exists() else None
    for _, run, files in expired:
        if any(os.path.lexists(run / name) for name in ("KEEP", "backup-location", "active-test")):
            continue
        if installed and digest(run / "out/fidont-pi-arm64") == installed:
            continue
        if any(p in protected or p.parent in protected or run in protected for p in files):
            continue
        # Check the entire set before removing any file. Retain changed disks,
        # hard links, and base copies whose original inputs have been replaced.
        snapshot = {p: p.lstat() for p in files}
        if any(s.st_nlink != 1 or s.st_dev != runs.stat().st_dev or
               s.st_uid != os.getuid() or digest(p) != files[p]
               for p, s in snapshot.items()):
            continue
        if any(digest(runs.parent / "inputs" / p.name) != files[p]
               for p in files if p.parent.name == "base"):
            continue
        for p, saved in snapshot.items():
            now = p.lstat()
            if (not regular(p) or not os.path.samestat(now, saved) or
                    now.st_ctime_ns != saved.st_ctime_ns):
                raise RuntimeError(f"disk changed during cleanup: {p}")
        for p in files:
            p.unlink()
        (run / RECEIPT).rename(run / ".retired-vm")
        print(f"VM retention: retired {len(files)} disks from {run.name}")


if __name__ == "__main__":
    retire(Path(sys.argv[1]))
