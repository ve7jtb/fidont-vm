"""Refresh or verify VM statements using the runner's in-memory GetInfo."""
import argparse
import base64
import hashlib
import fcntl
import uuid
import os
import re
import shutil
import tempfile
import json
from pathlib import Path
import sys


# SHA-256 of DER certificates for this VM profile in MTC, packed order.
ROOTS = ["5f468ea04120261ba2707989b83b8eaf40ce690a51f2a2ac13e28a988497c1f2",
         "8e0e85e2993df8e825419037eb35a6238ec049fa8a9464b23fe0a64c609a86ab"]


def validate_trust(statement, anchors, name):
    # These five VM profiles pin both MTC and packed issuers. Do not
    # publish those anchors for a different or incomplete format set.
    if (statement.get("attestationFormats") != ["mtc", "packed"]
            or statement.get("attestationTypes") != ["basic_full"]):
        raise ValueError(f"{name}: inconsistent VM attestation formats or types")
    roots = statement.get("attestationRootCertificates")
    if not isinstance(roots, list) or not all(isinstance(r, str) for r in roots) or [
        hashlib.sha256(base64.b64decode(r, validate=True)).hexdigest() for r in roots
    ] != ROOTS:
        raise ValueError(f"{name}: missing or unexpected VM attestation roots")
    if statement.get("mtcTrustAnchors") != anchors:
        raise ValueError(f"{name}: missing or unexpected VM MTC anchors")


def verify_mtc(evidence, anchors, aaguid, store_sha256):
    if not isinstance(store_sha256, str) or not re.fullmatch("[0-9a-f]{64}", store_sha256):
        raise ValueError("Missing VM store fingerprint")
    seen = set()
    for line in evidence.splitlines():
        role, guid, digest, ca, serial, start, end, root, public = line.split()
        if digest != store_sha256 or guid != aaguid:
            raise ValueError("MTC evidence belongs to a different store or AAGUID")
        if role not in ("batch", "enterprise") or role in seen:
            raise ValueError("Unexpected MTC credential")
        seen.add(role)
        anchor = anchors[int(role == "enterprise")]
        serial, start, end = map(int, (serial, start, end))
        def decode(value):
            return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
        if (decode(ca) != decode(anchor["caId"]) or not start <= serial % (1 << 48) < end
                or not any((s["logNumber"], s["start"], s["end"], decode(s["rootHash"]))
                           == (serial >> 48, start, end, decode(root)) for s in anchor["subtrees"])):
            raise ValueError(f"{role} credential does not match the trusted MTC subtree")
        if role == "batch" and not any(k["serial"] == serial and decode(k["coseKey"]) == decode(public)
                                       for k in anchor["batchKeys"]):
            raise ValueError("MTC batch public key mismatch")
        if not decode(public):
            raise ValueError(f"Missing {role} public key")
    if seen != {"batch", "enterprise"}:
        raise ValueError("VM requires batch and enterprise MTC evidence")


# Keep in sync with metadata::ALL_CRED_ALGS. Validate the independent COSE
# representation before a live statement can replace the release inventory.
ALGORITHMS = {
    -7: "secp256r1_ecdsa_sha256_raw",
    -35: "secp384r1_ecdsa_sha384_raw",
    -36: "secp521r1_ecdsa_sha512_raw",
    -47: "secp256k1_ecdsa_sha256_raw",
    -267: "brainpoolp384r1_ecdsa_sha384_raw",
    -268: "brainpoolp512r1_ecdsa_sha512_raw",
    -8: "ed25519_eddsa_sha512_raw",
    -53: "ed448_eddsa_shake256_raw",
    -48: "mldsa44_mldsa_raw",
    -49: "mldsa65_mldsa_raw",
    -50: "mldsa87_mldsa_raw",
    -56: "mldsa65_es384_raw",
    -57: "mldsa87_es384_raw",
    -59: "fndsa512_fndsa_raw",
    -60: "fndsa1024_fndsa_raw",
    -37: "rsassa_pss_sha256_raw",
    -38: "rsassa_pss_sha384_raw",
    -39: "rsassa_pss_sha512_raw",
    -257: "rsassa_pkcsv15_sha256_raw",
    -258: "rsassa_pkcsv15_sha384_raw",
    -259: "rsassa_pkcsv15_sha512_raw",
}


def verification_details(info):
    # Match metadata_for_profile in metadata.rs, including the PIN floor.
    minimum = info.get("minPINLength")
    always = info.get("options", {}).get("alwaysUv", False)
    if type(minimum) is not int or minimum < 0 or type(always) is not bool:
        raise ValueError("Invalid GetInfo PIN policy")
    presence = {"userVerificationMethod": "presence_internal"}
    pin = {"userVerificationMethod": "passcode_external",
           "caDesc": {"base": 10, "minLength": max(4, minimum),
                      "maxRetries": 8, "blockSlowdown": 0}}
    optional = [] if always else [[presence], [{"userVerificationMethod": "none"}]]
    return [[presence, pin], *optional, [pin]]


def validate_info(live):
    info = live["authenticatorGetInfo"]
    if live.get("userVerificationDetails") != verification_details(info):
        raise ValueError("User verification details disagree with GetInfo PIN policy")
    entries = info.get("algorithms")
    if not isinstance(entries, list) or not entries or any(
            not isinstance(e, dict) or e.get("type") != "public-key"
            or type(e.get("alg")) is not int or e["alg"] not in ALGORITHMS for e in entries):
        raise ValueError("Invalid GetInfo algorithms")
    names = [ALGORITHMS[e["alg"]] for e in entries]
    if len(set(names)) != len(names) or live.get("authenticationAlgorithms") != names:
        raise ValueError("GetInfo algorithm mismatch")
    versions = info.get("versions", [])
    upv = [{"major": 1, "minor": n} for n in (0, 1, 3) if f"FIDO_2_{n}" in versions]
    if (not upv or not isinstance(versions, list) or live.get("upv") != upv
            or uuid.UUID(live["aaguid"]).hex != info.get("aaguid")
            or type(info.get("firmwareVersion")) is not int
            or live.get("authenticatorVersion") != info["firmwareVersion"]
            or live.get("attestationFormats") != info.get("attestationFormats", ["packed"])
            or live.get("attachmentHint") != (["external", "wired"] if "usb" in info.get("transports", [])
                                               else ["external"])):
        raise ValueError("Statement disagrees with GetInfo")


def project(template, live):
    result = dict(template)
    for key in ("aaguid", "authenticatorVersion", "upv", "keyProtection", "matcherProtection",
                "attachmentHint", "authenticationAlgorithms", "attestationFormats", "attestationTypes",
                "userVerificationDetails", "publicKeyAlgAndEncodings"):
        result[key] = live[key]
    result.pop("cryptoStrength", None)
    info = dict(live["authenticatorGetInfo"])
    for key in ("encIdentifier", "encCredStoreState", "remainingDiscoverableCredentials"):
        info.pop(key, None)
    result["authenticatorGetInfo"] = info
    return result


def exchange(left, right):
    # Both directories are siblings on one filesystem. Refuse a non-atomic
    # fallback on hosts or filesystems without directory exchange support.
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    if sys.platform == "darwin":
        rc = libc.renamex_np(os.fsencode(left), os.fsencode(right), 2)  # RENAME_SWAP
    elif sys.platform.startswith("linux") and hasattr(libc, "renameat2"):
        rc = libc.renameat2(-100, os.fsencode(left), -100, os.fsencode(right), 2)  # RENAME_EXCHANGE
    else:
        raise OSError("Atomic directory exchange is unavailable")
    if rc:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def snapshot(folder):
    return {p.relative_to(folder): (p.lstat().st_mode, p.lstat().st_mtime_ns,
                                    os.readlink(p) if p.is_symlink() else
                                    hashlib.sha256(p.read_bytes()).digest() if p.is_file() else None)
            for p in folder.rglob("*")}


def publish(folder, updates, before):
    tmp = Path(tempfile.mkdtemp(dir=folder.parent, prefix=".metadata-stage-"))
    keep = False
    try:
        stage = shutil.copytree(folder, tmp / "metadata", symlinks=True)
        for name, data in updates.items():
            path = stage / name
            if path.is_symlink():
                raise ValueError(f"Refusing metadata symlink {name}")
            with path.open("w", encoding="utf-8") as output:
                output.write(data)
                output.flush()
                os.fsync(output.fileno())
        if snapshot(folder) != before:
            raise RuntimeError("Metadata changed during preparation")
        exchange(stage, folder)
        # A non-cooperating editor can write between the check and swap.
        # Never delete the displaced tree on conflict or inspection error.
        keep = True
        if snapshot(stage) != before:
            raise RuntimeError(f"Concurrent edits preserved in {stage}")
        keep = False
    finally:
        if not keep:
            shutil.rmtree(tmp)


def check(folder, live, write=False, evidence=None):
    # The parent remains stable across directory exchanges.
    fd = os.open(folder.parent, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX if write else fcntl.LOCK_SH)
        check_locked(folder, live, write, evidence)
        if write:
            os.fsync(fd)
    finally:
        os.close(fd)


def check_locked(folder, live, write, evidence):
    before = snapshot(folder) if write else None
    anchors = [json.loads((folder / n).read_text())
               for n in ("mtc_batch_trust_anchor.json", "enterprise_mtc_trust_anchor.json")]
    if [hashlib.sha256(json.dumps(a, sort_keys=True).encode()).hexdigest() for a in anchors] != [
        "3f0cb95ab9e4f61ca07e6a8036811300f65c34b8fc00f6a52857cbf59c1d6909",
        "e1fbd9ee57d945885b9032b620d9b7e9100773a311d178942acc9f1eccdfd61b",
    ]:
        raise ValueError("Invalid VM anchor inventory")
    store_sha256 = live.get("store_sha256")
    if "statement" in live:
        live = live["statement"]
    validate_trust(live, anchors, "provisioned VM")
    validate_info(live)
    names = ["fidont_mds3_metadata.json", "metadata_mldsa_all_mtc.json",
             *[f"metadata_mldsa{level}_mtc.json" for level in (44, 65, 87)]]
    updates = {}
    for name in names:
        path = folder / name
        original = json.loads(path.read_text())
        validate_trust(original, anchors, name)
        expected = project(original, live)
        if write:
            updates[name] = json.dumps(expected, indent=2, ensure_ascii=False) + "\n"
        elif original != expected:
            raise ValueError(f"{name} differs from provisioned VM GetInfo")

    if evidence is not None:
        verify_mtc(evidence, anchors, live["authenticatorGetInfo"]["aaguid"], store_sha256)
    elif write or store_sha256 is not None:
        raise ValueError("VM publication requires matching MTC evidence")
    if write:
        publish(folder, updates, before)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--mtc-evidence", type=Path)
    args = parser.parse_args()
    check(Path(__file__).resolve().parents[2] / "metadata", json.load(sys.stdin), args.write,
          args.mtc_evidence.read_text() if args.mtc_evidence else None)
