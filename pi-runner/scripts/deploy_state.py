"""Quiesced Touchly2 deployment journal. Run with the service stopped."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import fcntl
import stat
import subprocess
import sys
import tempfile

STORE = "var/lib/fidont/store.bin"
SCP = "var/lib/fidont/scp_keys.bin"
VH = "etc/systemd/system/virtualhere-fidont.service"
GADGET = "etc/systemd/system/fidont-usb-gadget.service"
UNITS = (VH, GADGET)
STATE = (*UNITS, STORE, SCP, "var/lib/fidont/packed_attestation.json",
         "etc/default/fidont-pi", "etc/systemd/system/fidont-pi.service")
BIN = ("fidont-pi", "fidont-provision-store", "fidont-usb-gadget.sh")
FILES = STATE + tuple("usr/local/bin/" + name for name in BIN)


def digest(path):
    if path.is_symlink():
        raise ValueError(f"unexpected link {path}")
    if not path.exists():
        return None
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def replace(src, dst, mode, expected):
    with tempfile.NamedTemporaryFile(dir=dst.parent, delete=False) as tmp:
        with src.open("rb") as stream:
            shutil.copyfileobj(stream, tmp)
        tmp.flush()
        os.fchmod(tmp.fileno(), mode)
        os.fsync(tmp.fileno())
    temp = Path(tmp.name)
    try:
        if digest(temp) != expected:
            raise ValueError(f"copy verification failed for {dst}")
        os.replace(temp, dst)
        sync_dir(dst.parent)
    finally:
        temp.unlink(missing_ok=True)


def check_paths(text):
    for option, name in (("--store", STORE), ("--scp-keys", SCP)):
        for match in re.finditer(re.escape(option) + r"(?=[=\s'\";]|$)", text):
            tail = text[match.end():].lstrip().removeprefix("=").lstrip()
            value = re.split(r"[\s'\";]", tail.lstrip(chr(39) + chr(34)), maxsplit=1)[0]
            if value != "/" + name:
                raise ValueError(f"Cannot journal custom {option} path. Deployment refused")


def check_config(root):
    for name in ("etc/default/fidont-pi", "etc/systemd/system/fidont-pi.service"):
        path = root / name
        if path.is_file():
            check_paths("\n".join(line for line in path.read_text().splitlines()
                                  if not line.lstrip().startswith(("#", ";"))))


def require_upgrade_state(root):
    for name in (STORE, SCP):
        path = root / name
        if path.is_symlink() or not path.is_file() or not path.stat().st_size:
            raise ValueError(f"Missing or invalid {name}. Check mounts and restore the original state before upgrading")


def preflight():
    require_upgrade_state(Path("/"))
    check_config(Path("/"))
    for prop in ("ExecStart", "Environment"):
        check_paths(subprocess.check_output(
            ["systemctl", "show", "fidont-pi", "-p", prop, "--value"], text=True))
    pid = int(subprocess.check_output(
        ["systemctl", "show", "fidont-pi", "-p", "MainPID", "--value"], text=True))
    if pid:
        args = Path(f"/proc/{pid}/cmdline").read_bytes().decode().split("\0")
        for i, arg in enumerate(args):
            if arg in ("--store", "--scp-keys"):
                expected = STORE if arg == "--store" else SCP
                if args[i+1] != "/" + expected:
                    raise ValueError(f"Active {arg} differs from recovery journal")


def snapshot(root, backup, previous, candidate):
    check_config(root)
    backup.mkdir(mode=0o700, exist_ok=True)
    if any(backup.iterdir()):
        raise ValueError("backup directory must be empty")
    os.chmod(backup, 0o700)
    records = {}
    for name in FILES:
        path = root / name
        sha = digest(path)
        records[name] = {"sha256": sha}
        if sha:
            records[name]["mode"] = stat.S_IMODE(path.stat().st_mode)
            target = backup / name
            directory = backup
            for part in Path(name).parent.parts:
                directory /= part
                directory.mkdir(mode=0o700, exist_ok=True)
                sync_dir(directory.parent)
            replace(path, target, 0o600, sha)
    for name in FILES:
        if digest(backup / name) != records[name]["sha256"]:
            raise ValueError(f"snapshot verification failed for {name}")
    plan = {"format": 4, "previous": previous, "candidate": candidate, "files": records}
    return plan


def updated_unit(path):
    # Keep distro/architecture-specific paths, environment and local settings.
    lines = iter(path.read_text().splitlines(keepends=True))
    output = []
    section = ""
    for first in lines:
        raw = [first]
        logical = first.strip()
        if not logical.startswith(("#", ";")):
            while logical.endswith("\\"):
                for line in lines:
                    raw.append(line)
                    if not line.lstrip().startswith(("#", ";")):
                        logical = logical[:-1] + " " + line.strip()
                        break
                else:
                    raise ValueError("Unterminated systemd continuation")
            if logical.startswith("["):
                section = logical
            match = re.fullmatch(r"After\s*=\s*(.*)", logical)
            if section == "[Unit]" and match:
                deps = match[1].split()
                keep = [dep for dep in deps if dep != "fidont-usb-gadget.service"]
                if len(keep) != len(deps):
                    output.extend(line for line in raw if line.lstrip().startswith(("#", ";")))
                    if keep:
                        output.append("After=" + " ".join(keep) + "\n")
                    continue
        output.extend(raw)
    return "".join(output).encode()


def verify_guest_units(root):
    # Resolve dependencies and drop-ins against the mounted guest, never
    # execute its generators or assume the optional VirtualHere unit exists.
    names = ["fidont-pi.service"]
    for name in ("fidont-usb-gadget.service", "virtualhere-fidont.service", "virtualhere.service"):
        if any((root / directory / name).is_file() for directory in
               ("etc/systemd/system", "usr/lib/systemd/system", "lib/systemd/system")):
            names.append(name)
    result = subprocess.run(["systemd-analyze", "verify", "--root=" + str(root),
                             "--generators=no", "--man=no", *names],
                            env={**os.environ, "LC_ALL": "C"}, capture_output=True, text=True)
    if result.returncode or "ordering cycle" in result.stderr.lower():
        raise ValueError("Guest systemd verification failed: " + result.stderr)


def stage_units(backup, plan):
    if plan["files"][VH]["sha256"]:
        staged = backup / "candidate.service"
        with staged.open("xb") as stream:
            stream.write(updated_unit(backup / VH))
            stream.flush()
            os.fsync(stream.fileno())
        plan["unit"] = digest(staged)


def guest_credential_defaults(root):
    """Normalize only disposable release images, never live upgrade settings."""
    path = root.resolve() / "etc/default/fidont-pi"
    if path.resolve() != path or not path.is_file():
        raise ValueError("unexpected guest configuration path")
    lines = [line for line in path.read_text().splitlines()
             if not re.match(r"^\s*FIDONT_CREDENTIAL_MANAGEMENT\s*=", line)]
    lines.append("FIDONT_CREDENTIAL_MANAGEMENT=full")
    with tempfile.TemporaryDirectory() as tmp:
        staged = Path(tmp) / "fidont-pi"
        staged.write_text("\n".join(lines) + "\n")
        replace(staged, path, stat.S_IMODE(path.stat().st_mode), digest(staged))


def guest_units(root):
    path = root.resolve() / VH
    if path.parent.resolve() != path.parent or path.is_symlink():
        raise ValueError("unexpected guest unit path")
    if digest(path):
        with tempfile.TemporaryDirectory() as tmp:
            staged = Path(tmp) / "candidate.service"
            staged.write_bytes(updated_unit(path))
            replace(staged, path, stat.S_IMODE(path.stat().st_mode), digest(staged))


def prepare(root, backup, previous, candidate, tool, runner, gadget):
    require_upgrade_state(root)
    plan = snapshot(root, backup, previous, candidate)
    require_upgrade_state(backup)
    stage_units(backup, plan)
    staged = backup / "executables"
    staged.mkdir(mode=0o700)
    plan["executables"] = {}
    for name, source in zip(BIN, (runner, tool, gadget), strict=True):
        sha = digest(Path(source))
        if not sha:
            raise ValueError(f"missing candidate executable {name}")
        replace(Path(source), staged / name, 0o700, sha)
        plan["executables"]["usr/local/bin/" + name] = sha
    helper = staged / BIN[1]
    if plan["files"][SCP]["sha256"]:
        subprocess.run([helper, "--validate-scp", backup / SCP], check=True)
    source = backup / STORE
    subprocess.run([helper, "--store", source, "--prepare-deployment",
                    "--out", backup / "candidate.bin"], check=True)
    plan["migration"] = digest(backup / "candidate.bin")
    if not plan["migration"]:
        raise ValueError("missing initialized store")
    with (backup / "plan.json").open("x") as f:
        json.dump(plan, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    sync_dir(backup)
    sync_dir(backup.parent)


def apply(root, backup, rollback):
    plan = json.loads((backup / "plan.json").read_text())
    records = plan["files"]
    files = tuple(n for n in FILES if n not in UNITS) if plan["format"] == 3 else FILES
    if (plan["format"] not in (3, 4) or set(records) != set(files)
            or set(plan["executables"]) != set(FILES) - set(STATE)):
        raise ValueError("unsupported recovery journal")
    candidates = dict(plan["executables"])
    if plan.get("unit"):
        if plan["format"] != 4 or not records[VH]["sha256"]:
            raise ValueError("unexpected service migration")
        candidates[VH] = plan["unit"]
        if not rollback and digest(backup / "candidate.service") != candidates[VH]:
            raise ValueError("damaged staged service")
    if plan.get("migration"):
        candidates[STORE] = plan["migration"]
    if plan.get("initial_scp"):
        if records[SCP]["sha256"] is not None:
            raise ValueError("cannot replace an existing SCP identity")
        candidates[SCP] = plan["initial_scp"]
    for name in files:
        original = records[name]["sha256"]
        if digest(backup / name) != original:
            raise ValueError(f"damaged backup for {name}")
        current = digest(root / name)
        expected = candidates.get(name)
        if current != original and not (rollback and expected and current == expected):
            raise ValueError(f"{name} changed independently. Preserve current state and reconcile manually")
        if rollback and original is None and current is not None and name in STATE:
            staged = backup / ("candidate.scp" if name == SCP else "candidate.bin")
            if digest(staged) != current:
                raise ValueError(f"Cannot remove {name}: restore {staged} from the live file before retrying rollback")
        if not rollback and name not in STATE:
            if not expected or digest(backup / "executables" / Path(name).name) != expected:
                raise ValueError(f"damaged staged executable {name}")
    if not rollback:
        for name, artifact in ((STORE, "candidate.bin"), (SCP, "candidate.scp")):
            if name in candidates and digest(backup / artifact) != candidates[name]:
                raise ValueError(f"damaged staged state for {name}")
        (root / STORE).parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if SCP in candidates:
            replace(backup / "candidate.scp", root / SCP, 0o600, candidates[SCP])
        if plan.get("migration"):
            replace(backup / "candidate.bin", root / STORE, 0o600, plan["migration"])
        if VH in candidates:
            replace(backup / "candidate.service", root / VH, records[VH]["mode"], candidates[VH])
        for name, sha in plan["executables"].items():
            replace(backup / "executables" / Path(name).name, root / name, 0o755, sha)
        return
    for name in files:
        dst, rec = root / name, records[name]
        if digest(dst) == rec["sha256"]:
            continue
        if rec["sha256"] is None:
            dst.unlink()
            sync_dir(dst.parent)
        else:
            replace(backup / name, dst, rec["mode"] if name not in STATE or name in UNITS else 0o600, rec["sha256"])
    print("Restored", plan["previous"], "from", backup)


if __name__ == "__main__":
    os.umask(0o077)
    action, directory, *args = sys.argv[1:]
    if action == "preflight":
        preflight()
        sys.exit(0)
    if action == "guest-units":
        root = Path(directory).resolve()
        if root == Path("/") or not root.is_mount():
            raise SystemExit("expected mounted guest root")
        guest_credential_defaults(root)
        guest_units(root)
        verify_guest_units(root)
        sys.exit(0)
    if subprocess.run(["systemctl", "is-active", "--quiet", "fidont-pi"]).returncode != 3:
        raise SystemExit("Stop fidont-pi before updating or recovering state")
    # Coordinate with the Rust runner and offline writer across replacements.
    lock_path = Path("/" + STORE + ".lock")
    lock_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    if action == "prepare":
        prepare(Path("/"), Path(directory), *args)
    elif action in ("migrate", "recover"):
        apply(Path("/"), Path(directory), action == "recover")
        subprocess.run(["systemctl", "daemon-reload"], check=True)
        if action == "migrate" and Path("/", VH).exists():
            deps = subprocess.check_output(["systemctl", "show", "-p", "After", "--value",
                                            "virtualhere-fidont.service"], text=True).split()
            if "fidont-usb-gadget.service" in deps:
                raise SystemExit("VirtualHere still ordered after gadget")
    else:
        raise SystemExit("expected prepare, migrate or recover")
