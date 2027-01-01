"""Shared checks for Touchly2 outputs, offline bundles and release packaging."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

TARGETS = {"arm64": "aarch64-unknown-linux-gnu", "amd64": "x86_64-unknown-linux-gnu"}
PROFILE = {
    "fndsa_backend": "binary64-hardened",
    "fndsa_float_profile": "hardened",
    "fndsa_keygen_version": 1,
    "fndsa_self_check": True,
}


METADATA = ("fidont_mds3_metadata.json", "enterprise_mtc_trust_anchor.json",
            "mtc_batch_trust_anchor.json", "metadata_mldsa_all_mtc.json",
            "metadata_mldsa44_mtc.json", "metadata_mldsa65_mtc.json", "metadata_mldsa87_mtc.json",
            "metadata_tpm.json", "metadata_u2f.json")


def management_files(root, rev, pi):
    """Read tools from Git objects at the Cargo pin, ignoring worktree edits."""
    import os
    import subprocess
    cargo = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    repos = [Path(os.environ.get("OPENSK_ROOT", root.parent / "OpenSK")),
             *cargo.glob("git/checkouts/opensk-*/" + rev[:7])]
    names = ["tools/configure.py", "tools/authenticator_config.py", "tools/gen_key_materials.sh",
             "tools/openssl/fidont.conf", "tools/openssl/root-ca.conf", "tools/openssl/signing-ca.conf"]
    for repo in repos:
        if not repo.is_dir():
            continue
        try:
            files = {n: subprocess.check_output(["git", "-C", repo, "show", f"{rev}:{n}"],
                                                stderr=subprocess.DEVNULL) for n in names}
            break
        except subprocess.CalledProcessError:
            continue
    else:
        raise RuntimeError(f"Missing OpenSK management tools at {rev}")
    # Only ship the documented test identities from the pinned Git object.
    # No local CA databases, generated credentials or worktree files.
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    for group in ("mldsa44_p256", "p521", "mldsa44", "mldsa65", "mldsa87", "enterprise"):
        folder = "crypto_data_" + group
        allowed = {"aaguid.txt", "fidont.key", "fidont_cert.pem", "fidont_cert.der",
                   "fidont_mldsa87ca_cert.pem", "fidont_ext.cnf",
                   "ca/root-ca.pem", "ca/signing-ca.pem", "ecparams.pem", "mtc_trust_anchor.json"}
        if group == "enterprise":
            allowed = {"enterprise_root_ca.pem", "enterprise_root_ca_es384.pem",
                       "enterprise_root_ca_rsa4096.pem", "fidont_cert.der",
                       "gen_enterprise_key.py", "fidont_ext.cnf"}
        tracked = subprocess.check_output(["git", "-C", repo, "ls-tree", "-r", "--name-only",
                                           rev, "--", folder], text=True).splitlines()
        for name in tracked:
            if name.removeprefix(folder + "/") in allowed:
                files[name] = subprocess.check_output(["git", "-C", repo, "show", f"{rev}:{name}"])
        if group in ("mldsa44_p256", "p521"):
            key = serialization.load_pem_private_key(files[folder + "/fidont.key"], password=None)
            cert = x509.load_pem_x509_certificate(files[folder + "/fidont_cert.pem"])
            if not isinstance(key, ec.EllipticCurvePrivateKey) or key.public_key() != cert.public_key():
                raise RuntimeError(f"Invalid pinned test identity in {folder}")
            size = (key.key_size + 7) // 8
            # P-256 is raw. P-521 uses CBOR [-36, bstr(66)].
            prefix = {"secp256r1": b"", "secp521r1": bytes.fromhex("8238235842")}[key.curve.name]
            files[folder + "/ckey.cbor"] = prefix + key.private_numbers().private_value.to_bytes(size, "big")
            files[folder + "/fidont_cert.der"] = cert.public_bytes(serialization.Encoding.DER)
    files["tools/requirements.txt"] = b"colorama\ncryptography\nfido2\nhid\ntqdm\n"
    for name in ["README.md", "bin/fidont-vm", *("metadata/" + n for n in METADATA)]:
        files[name] = (root / name).read_bytes()
    if pi:
        for extra in ("README.md", "utm/README.md", "utm/create-utm-vm.py"):
            name = "pi-runner/" + extra
            files[name] = (root / name).read_bytes()
        for unit in ("fidont-pi", "fidont-usb-gadget", "virtualhere-fidont"):
            name = f"pi-runner/systemd/{unit}.service"
            files[name] = (root / name).read_bytes()
        files["install-pi5.sh"] = (root / "pi-runner/install-pi5.sh").read_bytes()
    return files


def file_record(path: Path) -> dict:
    if path.is_symlink() or not path.is_file():
        raise RuntimeError(f"Missing or non-regular artifact: {path}")
    with path.open("rb") as stream:
        digest = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
        return {"size_bytes": path.stat().st_size, "sha256": digest.hexdigest()}


def check_record(name, recorded, actual):
    if (not isinstance(recorded, dict)
            or type(recorded.get("size_bytes")) is not int
            or recorded["size_bytes"] != actual["size_bytes"]
            or recorded.get("sha256") != actual["sha256"]):
        raise RuntimeError(f"Missing or mismatched size/SHA-256 for {name}")


def extract_binary_build_identity(data: bytes, prefix=b"FIDONT_BUILD_IDENTITY=") -> dict | None:
    index = data.find(prefix + b"{")
    if index < 0:
        return None
    start = index + len(prefix)
    end = data.find(b"\0", start)
    if end < 0 or data.find(prefix + b"{", start) >= 0:
        raise RuntimeError("Missing terminator or ambiguous compiled build identity")
    return json.loads(data[start:end])


def verify_identity(name, identity, expected, arch):
    if not isinstance(identity, dict) or identity.get("version") != expected["fidont_vm_version"]:
        raise RuntimeError(f"{name}: missing compiled identity or version mismatch")
    required = {
        "fidont_commit": expected["fidont_vm_commit"],
        "opensk_commit": expected["opensk_commit"],
        "rust_toolchain": expected["rust_toolchain"],
        "target": TARGETS[arch],
        "source_sha256": expected["source_sha256"],
        "vendor_sha256": expected["vendor_sha256"],
        **PROFILE,
    }
    for key, value in required.items():
        actual = identity["build"].get(key)
        if not value or type(actual) is not type(value) or actual != value:
            raise RuntimeError(f"{name}: compiled {key}={actual!r}, expected {value!r}")
    return identity


def verify_binary(path, expected, arch):
    return verify_identity(path.name, extract_binary_build_identity(path.read_bytes()), expected, arch)


def check_sources(actual, expected):
    for key, value in expected.items():
        if value in (None, "") or type(actual.get(key)) is not type(value) or actual.get(key) != value:
            raise RuntimeError(f"Source mismatch on {key}: {actual.get(key)!r} != {value!r}")
    for key in ("fidont_vm_commit", "opensk_commit"):
        if not re.fullmatch("[0-9a-f]{40}", actual[key]):
            raise RuntimeError(f"Invalid {key}")


def bundle_inventory(root):
    return {p.relative_to(root).as_posix(): file_record(p)
            for p in sorted(root.rglob("*")) if p.is_file() and p != root / "BUILD_PROVENANCE.json"}


def verify_builder_inputs(manifest, allow_unverified=False):
    if type(manifest.get("schema_version")) is not int or manifest["schema_version"] != 2:
        raise RuntimeError("Unsupported builder schema")
    if not isinstance(manifest.get("source_archive_sha256"), str) or not re.fullmatch("[0-9a-f]{64}", manifest["source_archive_sha256"]):
        raise RuntimeError("Missing builder source archive SHA-256")
    bases = manifest.get("base_images")
    if not isinstance(bases, dict) or not set(bases) <= set(TARGETS):
        raise RuntimeError("Invalid base inventory")
    for arch, base in bases.items():
        if (not isinstance(base, dict) or type(base.get("verified")) is not bool
                or (not base["verified"] and not allow_unverified)
                or not isinstance(base.get("base_image_sha256"), str)
                or not re.fullmatch("[0-9a-f]{64}", base["base_image_sha256"])):
            raise RuntimeError(f"Missing verified {arch} base image digest")


def verify_outputs(out, native_only, images, source, allow_unverified=False):
    """Reopen the completed manifest and artifacts before touching the service."""
    manifest = json.loads((out / "BUILD_PROVENANCE.json").read_text())
    targets = {"arm64"} if native_only else set(TARGETS)
    expected = set()
    for arch in targets:
        expected.update((f"fidont-pi-{arch}", f"fidont-provision-store-linux-{arch}"))
        if images:
            expected.update((f"fidont-ctap23-{arch}.qcow2", f"FIDOnt-CTAP23-{arch}.qcow2.xz",
                             f"fidont-ctap23-{arch}.vmdk", f"fidont-ctap23-{arch}-stream.vmdk"))
    if (set(manifest["applications"]) != targets or set(manifest["helpers"]) != targets
            or set(manifest["base_images"]) != (targets if images else set())
            or set(manifest["artifacts"]) != expected):
        raise RuntimeError("Incomplete build outputs")
    verify_builder_inputs(manifest, allow_unverified)
    archive = file_record(out.parent / "source.tar.gz")
    if not archive["size_bytes"] or archive["sha256"] != manifest["source_archive_sha256"]:
        raise RuntimeError("Source archive fingerprint mismatch")
    if images:
        folder = out.parent / "base"
        pins = folder / "BASE_IMAGES.sha256"
        lines = pins.read_text().splitlines() if pins.is_file() else []
        for arch, base in manifest["base_images"].items():
            name = f"fidont-ctap23-{arch}.qcow2"
            record = file_record(folder / name)
            if not record["size_bytes"] or base["base_image_sha256"] != record["sha256"]:
                raise RuntimeError(f"{arch} base image fingerprint mismatch")
            if base["verified"] != pins.is_file() or (base["verified"] and not any(
                    re.fullmatch(record["sha256"] + r" [ *](?:\./)?" + re.escape(name), line, re.I)
                    for line in lines)):
                raise RuntimeError(f"{arch} base image verification mismatch")
    identity = {k: source[k] for k in ("fidont_vm_version", "fidont_vm_commit", "opensk_commit",
                "source_sha256", "builder_sha256", "vendor_sha256", "rust_toolchain", "cargo_lock_sha256", "source_dirty")}
    check_sources(manifest, identity)
    for name in expected:
        record = file_record(out / name)
        if not record["size_bytes"]:
            raise RuntimeError(f"Empty output {name}")
        check_record(name, manifest["artifacts"][name], record)
    for arch in targets:
        app = verify_binary(out / f"fidont-pi-{arch}", identity, arch)
        helper = verify_helper((out / f"fidont-provision-store-linux-{arch}").read_bytes(), identity, arch)
        if (app != manifest["applications"][arch] or helper != manifest["helpers"][arch]):
            raise RuntimeError(f"Recorded {arch} identity differs from compiled markers")


BUILDERS = (
    *("vm-builder/qualification/" + name for name in (
        "install-rust-tests.sh", "fixture.sh", "usb-events.awk", "dashboard.cjs",
        "profiles.cjs", "dashboard.sh", "fidont-dashboard-tests.service",
        "expectations.json", "reference.lock.json",
    )),
    "vm-builder/qualify-touchly2.sh", "vm-builder/retain_builds.py", "vm-builder/build-touchly2.sh", "vm-builder/build-vm-image.sh", "vm-builder/check-trixie.sh", "vm-builder/package-all.py",
    "pi-runner/package-bundle.sh", "pi-runner/install-pi5.sh", "pi-runner/utm/create-utm-vm.py",
    "pi-runner/scripts/deploy.sh", "pi-runner/scripts/deploy_state.py",
    "pi-runner/scripts/release_provenance.py", "pi-runner/scripts/vm_metadata.py",
)


def builder_inventory_digest(records):
    if missing := set(BUILDERS) - records.keys():
        raise RuntimeError(f"Missing builder inputs: {sorted(missing)}")
    selected = {k: records[k]["sha256"] for k in BUILDERS}
    return hashlib.sha256(json.dumps(selected, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def builder_digest(root):
    return builder_inventory_digest({k: file_record(Path(root) / k) for k in BUILDERS})


def source_candidates(root):
    root = Path(root)
    for pattern in (*BUILDERS, "pi-runner/Cargo.toml", "pi-runner/Cargo.lock", "pi-runner/build.rs",
                    "pi-runner/rust-toolchain.toml", "pi-runner/install-pi5.sh", "pi-runner/package-bundle.sh",
                    "pi-runner/src/**/*.rs", "pi-runner/src/bin/qualification/cases.txt", "pi-runner/systemd/*.service", "pi-runner/tests/*.rs",
                    "pi-runner/scripts/*.py", "pi-runner/scripts/*.sh", *("metadata/" + n for n in METADATA)):
        for p in root.glob(pattern):
            if (p.is_file() or p.is_symlink()) and "__pycache__" not in p.parts and p.name != ".DS_Store":
                yield p.relative_to(root).as_posix()


def source_files(root):
    import subprocess
    root = Path(root)
    actual = set(source_candidates(root))
    if (root / ".git").exists():
        tracked = subprocess.check_output(
            ["git", "ls-files", "-z", "--", "metadata", "pi-runner", "vm-builder"], cwd=root)
        allowed = set(tracked.decode().split(chr(0)))
    else:
        # Offline bundles carry the source inventory in lieu of a Git index.
        manifest = root / "BUILD_PROVENANCE.json"
        if not manifest.is_file():
            raise RuntimeError("Source inventory requires Git or BUILD_PROVENANCE.json")
        allowed = set(json.loads(manifest.read_text())["artifacts"])
    extra = actual - allowed
    if extra:
        raise RuntimeError(f"Unexpected source inputs: {sorted(extra)}")
    yield from sorted(actual)


def inventory_digest(records):
    selected = {k: v["sha256"] for k, v in records.items()
                if k.startswith(("pi-runner/src/", "pi-runner/systemd/", "pi-runner/tests/", "pi-runner/scripts/"))
                or re.fullmatch(r"pi-runner/(Cargo.toml|Cargo.lock|build.rs|rust-toolchain.toml|[^/]+\.sh)|metadata/[^/]+\.json", k)}
    if not {"pi-runner/src/main.rs", "pi-runner/src/lib.rs", "pi-runner/build.rs"} <= selected.keys():
        raise RuntimeError("Incomplete runner sources")
    return hashlib.sha256(json.dumps(selected, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def source_digest(root):
    return inventory_digest({k: file_record(Path(root) / k) for k in source_files(root)})


def dirty_tree(root):
    import subprocess
    return bool(subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=all"], cwd=root))


def verify_algorithms(status, info):
    expected = [entry["alg"] for entry in status["algorithms"]["credential"] if entry["enabled"] is True]
    actual = [entry["alg"] for entry in info["algorithms"]]
    if (not expected or any(type(x) is not int for x in expected + actual)
            or expected != actual or len(set(actual)) != len(actual)
            or any(entry.get("type") != "public-key" for entry in info["algorithms"])):
        raise RuntimeError(f"Ordered GetInfo algorithms mismatch: {expected} vs {actual}")


def vendor_digest(records):
    config = "pi-runner/.cargo/config.toml"
    inputs = {k: v["sha256"] for k, v in records.items()
              if k == config or k.startswith("pi-runner/vendor/")}
    if config not in inputs or len(inputs) < 2:
        raise RuntimeError("Missing offline vendor tree or Cargo configuration")
    return hashlib.sha256(json.dumps(inputs, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def vendor_tree(runner):
    vendor = runner / "vendor"
    records = {"pi-runner/vendor/" + k: v for k, v in bundle_inventory(vendor).items()}
    records["pi-runner/.cargo/config.toml"] = file_record(runner / ".cargo/config.toml")
    return vendor_digest(records)


def locked_vendor_digest(runner):
    import tempfile
    import subprocess
    import shutil
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        for name in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml"):
            shutil.copyfile(runner / name, stage / name)
        (stage / "src").mkdir()
        (stage / "src/main.rs").touch()
        (stage / ".cargo").mkdir()
        with (stage / ".cargo/config.toml").open("wb") as config:
            subprocess.run(["cargo", "vendor", "--locked", "--offline", "vendor"],
                           cwd=stage, stdout=config, stderr=subprocess.PIPE, check=True)
        return vendor_tree(stage)


def verify_helper(data, expected, arch):
    identity = extract_binary_build_identity(data, b"FIDONT_PROVISION_IDENTITY=")
    required = {k: expected[k] for k in ("fidont_vm_commit", "fidont_vm_version", "opensk_commit", "source_sha256", "vendor_sha256", "rust_toolchain")}
    required["target"] = TARGETS[arch]
    if identity != required:
        raise RuntimeError(f"Missing or incorrect {arch} provisioning identity")
    return identity


if __name__ == "__main__":
    import sys
    if "--vendor" in sys.argv:
        runner = Path(__file__).resolve().parents[1]
        print(vendor_tree(runner) if (runner / "vendor").is_dir() else "unvendored")
        sys.exit(0)
    print(source_digest(Path(__file__).resolve().parents[2]))
