"""Retire verified VM disk copies under the persistent builder lock."""
from contextlib import contextmanager, ExitStack
import fcntl
import hashlib
import shutil
import tempfile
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
    for path in root.rglob("*"):
        if path.is_symlink():
            protected.add(path.resolve())
        elif path.suffix.lower() in (".qcow", ".qcow2", ".qcow2-overlay") and path.is_file():
            with path.open("rb") as stream:
                header = stream.read(20)
                if header[:4] == b"QFI\xfb":
                    if len(header) < 20:
                        raise ValueError("truncated QCOW2 header")
                    offset, size = struct.unpack(">QI", header[8:])
                    if offset and size:
                        if size > 4096:
                            raise ValueError("invalid backing path")
                        stream.seek(offset)
                        raw = stream.read(size)
                        if len(raw) != size:
                            raise ValueError("truncated backing path")
                        protected.add((path.parent / os.fsdecode(raw)).resolve())
    for fd in Path("/proc").glob("[0-9]*/fd/*"):
        try:
            protected.add(Path(os.readlink(fd)))
        except OSError:
            continue
    for device in Path("/sys/block").glob("loop*/loop/backing_file"):
        protected.add(Path(device.read_text().strip()))
    return protected


PENDING = ".retiring-vm"
RETIRED = ".retired-vm"
ERRORS = (OSError, ValueError, KeyError, TypeError, RuntimeError)


def require(ok, reason):
    if not ok:
        raise ValueError(str(reason))


def checked_file(path, expected, size=None):
    require(regular(path), f"not a regular file: {path}")
    before = path.stat()
    require(before.st_size > 0 and (size is None or before.st_size == size),
            f"wrong size: {path}")
    require(digest(path) == expected, f"digest mismatch: {path}")
    unchanged(path, before)
    return before


def unchanged(path, before):
    now = path.lstat()
    require(regular(path) and os.path.samestat(before, now) and
            before.st_ctime_ns == now.st_ctime_ns, f"changed during verification: {path}")


def validate(run, marker=None):
    """Recheck all original build products before counting a fallback or deleting."""
    fingerprint, disks = inventory(run)
    if marker:
        require(regular(marker) and marker.read_text() == fingerprint, "receipt mismatch")
    manifest = run / "out/BUILD_PROVENANCE.json"
    data = json.loads(manifest.read_bytes())
    checked_file(run / "source.tar.gz", data["source_archive_sha256"])
    for arch in ARCHES:
        for name in (f"fidont-pi-{arch}", f"fidont-provision-store-linux-{arch}"):
            record = data["artifacts"][name]
            checked_file(run / "out" / name, record["sha256"], record["size_bytes"])
    snapshot = {}
    for path, expected in disks.items():
        if marker == run / PENDING and not os.path.lexists(path):
            continue
        size = data["artifacts"][path.name]["size_bytes"] if path.parent.name == "out" else None
        snapshot[path] = checked_file(path, expected, size)
    require(digest(manifest) == fingerprint, "manifest changed")
    return fingerprint, disks, snapshot


def check_inputs(root, disks):
    for disk, expected in disks.items():
        if disk.parent.name != "base":
            continue
        path = root / "inputs" / disk.name
        original = checked_file(path, expected)
        require(original.st_nlink == 1 and
                (not disk.exists() or not os.path.samestat(original, disk.stat())),
                f"shared base image: {path}")


def sync_dir(folder):
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_atomic(path, value):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as f:
        f.write(value)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, path)
    sync_dir(path.parent)


def protected(run, disks, refs):
    for name in ("KEEP", "backup-location", "active-test"):
        if os.path.lexists(run / name):
            return name
    for ref in run.glob(".overlay-*"):
        if not regular(ref):
            return "invalid overlay reference"
        path = ref.read_text().rstrip("\n")
        if not os.path.isabs(path) or os.path.lexists(path):
            return "registered overlay"
    if any(p in refs or p.parent in refs or run in refs for p in disks):
        return "disk in use"
    return None


def remove_set(root, run, marker, refs, report):
    _, disks, snapshot = validate(run, marker)
    require(not os.path.lexists(run / RETIRED), "conflicting retirement markers")
    check_inputs(root, disks)
    for path, saved in snapshot.items():
        require(saved.st_nlink == 1 and saved.st_dev == root.stat().st_dev
                and saved.st_uid == os.getuid(), f"unsafe file: {path}")
        unchanged(path, saved)
    reason = protected(run, disks, refs)
    if reason:
        return reason
    # The receipt binds the full removal inventory in BUILD_PROVENANCE.json.
    # Persist intent before unlinking. Only a pending set may have missing files.
    if marker == run / RECEIPT:
        require(not os.path.lexists(run / PENDING), "conflicting pending receipt")
        marker.rename(run / PENDING)
        sync_dir(run)
    for path, saved in snapshot.items():
        if protected(run, disks, refs):
            raise RuntimeError("protection added during retirement")
        unchanged(path, saved)
        path.unlink()
        report["files_removed"] += 1
        report["allocated_bytes_removed"] += saved.st_blocks * 512
    for folder in ("base", "out"):
        sync_dir(run / folder)
    (run / PENDING).rename(run / RETIRED)
    sync_dir(run)
    report["retired"].append(run.name)
    return None

@contextmanager
def locked(folder, exclusive):
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        mode = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
        fcntl.flock(fd, mode | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


@contextmanager
def deployment_guard(already_locked):
    path = Path("/run/fidont-install.lock")
    if already_locked or not path.exists():
        yield
    else:
        with path.open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            yield


def record_install(current):
    binary = current / "out/fidont-pi-arm64"
    sha = digest(binary)
    require(sha == digest(INSTALLED), "installed binary mismatch")
    write_atomic(current.parent.parent / "deployed-build.json",
                 json.dumps({"run": current.name, "sha256": sha}) + "\n")


def deployment(root):
    if not INSTALLED.exists():
        return None, None
    installed = digest(INSTALLED)
    pointer = root / "deployed-build.json"
    if pointer.exists():
        try:
            data = json.loads(pointer.read_text())
            name = data["run"]
            if (RUN.fullmatch(name) and data["sha256"] == installed and
                    digest(root / "runs" / name / "out/fidont-pi-arm64") == installed):
                return name, installed
        except ERRORS as error:
            print(f"Using installed hash for retention: {error}", file=sys.stderr)
    # An installation outside this builder has no reliable run ID.
    return None, installed


def disk_bytes(run):
    total = 0
    for arch in ARCHES:
        names = image_names(arch)
        for path in [run / "base" / names[0], *(run / "out" / name for name in names)]:
            try:
                total += path.lstat().st_blocks * 512
            except OSError:
                continue
    return total


def rotate(current, report):
    runs = current.parent
    root = runs.parent
    installed_run, installed_hash = deployment(root)
    earlier = []
    for run in runs.iterdir():
        if run == current or run.is_symlink() or not run.is_dir():
            continue
        if not RUN.fullmatch(run.name):
            continue
        if run.name[:16] >= current.name[:16]:
            report["skipped"][run.name] = "newer or concurrent"
            continue
        markers = [run / name for name in (PENDING, RECEIPT) if os.path.lexists(run / name)]
        if not markers:
            if not (run / RETIRED).exists():
                report["unmanaged_bytes"] += disk_bytes(run)
            continue
        if len(markers) != 1:
            report["errors"][run.name] = "ambiguous receipts"
            continue
        earlier.append((run, markers[0]))

    # UTC run IDs are assigned under build.lock. Never trust mutable receipt mtimes.
    earlier.sort(reverse=True)
    with ExitStack() as leases:
        for run, marker in earlier:
            if marker.name == PENDING:
                continue
            try:
                with ExitStack() as lease:
                    lease.enter_context(locked(run, False))
                    validate(run, marker)
                    leases.enter_context(lease.pop_all())
                report["fallback"] = run.name
                break
            except ERRORS as error:
                report["errors"][run.name] = str(error)
        else:
            return

        refs = references(root)
        for run, marker in earlier:
            if run.name == report["fallback"] or run.name in report["errors"]:
                continue
            try:
                with locked(run, True):
                    reason = protected(run, inventory(run)[1], refs)
                    if run.name == installed_run or (not installed_run and installed_hash and
                            digest(run / "out/fidont-pi-arm64") == installed_hash):
                        reason = "deployed"
                    if not reason:
                        reason = remove_set(root, run, marker, refs, report)
                    if reason:
                        report["skipped"][run.name] = reason
            except BlockingIOError:
                report["skipped"][run.name] = "busy"
            except ERRORS as error:
                report["errors"][run.name] = str(error)


def retire(current, deployed=False):
    root = Path.home() / "fidont-builds"
    runs = root / "runs"
    require(runs.resolve() == runs and current.parent == runs and
            current.resolve() == current and RUN.fullmatch(current.name), "unexpected run directory")
    report = dict(current=current.name, fallback=None, retired=[], skipped={}, errors={},
                  files_removed=0, allocated_bytes_removed=0, unmanaged_bytes=0)
    try:
        with deployment_guard(deployed), locked(current, False):
            fingerprint, _, _ = validate(current)
            require(not any(os.path.lexists(current / name) for name in
                            (PENDING, RETIRED, RECEIPT)), "existing receipt")
            write_atomic(current / RECEIPT, fingerprint)
            rotate(current, report)
    except ERRORS as error:
        report["errors"]["rotation"] = str(error)
    report["protected_bytes"] = sum(disk_bytes(runs / name) for name in report["skipped"])
    report["free_bytes"] = shutil.disk_usage(root).free
    write_atomic(current / "retention.json", json.dumps(report, indent=2, sort_keys=True) + "\n")
    print("VM retention:", json.dumps(report, sort_keys=True))
    return report


if __name__ == "__main__":
    current = Path(sys.argv[1])
    deployed = "--deployed" in sys.argv
    if deployed:
        record_install(current)
    if "--install-only" not in sys.argv:
        sys.exit(bool(retire(current, deployed)["errors"]))
