"""macOS qualification. Default operation only pings and reads GetInfo.
Use --isolated-source only with the temporary Touchly2 service in the guide.
"""

import argparse
import ctypes as c
import hashlib
import json
import os
import re
import sys
import subprocess
from pathlib import Path
from cryptography.exceptions import InvalidSignature
import time
import urllib.request as u
from concurrent.futures import ThreadPoolExecutor

from fido2 import cbor
from fido2 import hid as h
from fido2.cose import ES256
from fido2.ctap2 import Ctap2
from fido2.hid import CTAPHID
from fido2.webauthn import AuthenticatorData

if not __debug__:
    raise SystemExit("Assertions required")
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("target", choices=["nordic", "touchly2"])
parser.add_argument(
    "--isolated-source",
    help="Expected test build source SHA256 on the isolated Touchly2 tunnel",
)
parser.add_argument("--check-composite", action="store_true")
parser.add_argument("--session")
parser.add_argument("--restart-host", default="touchly2.local")
parser.add_argument("--identity-file")
args = parser.parse_args()
if args.session and not re.fullmatch("[a-f0-9]{32}", args.session):
    parser.error("Expected the qualification session identifier")
if args.check_composite and (args.target != "touchly2" or args.isolated_source):
    parser.error("--check-composite is for read-only Touchly2 checks")
if bool(args.session) != bool(args.isolated_source):
    parser.error("--isolated-source and --session are required together")
if args.target == "nordic" and args.isolated_source:
    parser.error("Nordic tests are read-only")
product = "Wasefire" if args.target == "nordic" else "Wasefire FIDOnt (touchly2)"
(d,) = [
    x
    for x in h.list_descriptors()
    if x.vid == 0x18D1 and x.pid == 0x239 and x.product_name == product
]
with h.CtapHidDevice(d, h.open_connection(d)) as dev:
    for n in (1, 57, 58, 64, 512, 1024):
        challenge = os.urandom(n)
        assert dev.ping(challenge) == challenge

    def info():
        raw = dev.call(CTAPHID.CBOR, b"\x04")
        assert raw[0] == 0
        return cbor.decode(raw[1:])

    a = info()
    for i in range(10):
        b = info()
        assert all(a[k] == b[k] for k in [1, 3, 4, 10, 14])
    print(
        product,
        a[1],
        a[14],
        [x["alg"] for x in a[10]],
        "6 ping sizes, 11 GetInfo passed",
    )

assert "FIDO_2_3" in a[1] and len(a[10]) > 0
assert len({entry["alg"] for entry in a[10]}) == len(a[10])
if not args.isolated_source and not args.check_composite:
    sys.exit(0)
verifier = Path(os.environ.get("FIDONT_VERIFIER", Path(__file__).resolve().parents[1] / "pi-runner/target/debug/verify-fndsa"))
if args.isolated_source and not os.access(verifier, os.X_OK):
    raise SystemExit("Build verify-fndsa before isolated qualification")
base = "http://127.0.0.1:19086"


def api(path, post=False):
    with u.urlopen(base + "/api/" + path, b"" if post else None, timeout=5) as r:
        return json.load(r)


def ok(code):
    if code:
        raise RuntimeError(hex(code & 0xFFFFFFFF))


l = c.CDLL("/System/Library/Frameworks/PCSC.framework/PCSC")
ctx = c.c_int32()
ok(l.SCardEstablishContext(2, None, None, c.byref(ctx)))


def find_reader():
    readers = c.create_string_buffer(4096)
    length = c.c_uint32(len(readers))
    ok(l.SCardListReaders(ctx, None, readers, c.byref(length)))
    (match,) = [x for x in readers.raw[:length.value].split(bytes(1)) if b"FIDOnt (touchly2)" in x]
    return match


reader = find_reader()
print(reader.decode(), d.product_name, flush=True)
dev = h.CtapHidDevice(d, h.open_connection(d))
ct = Ctap2(dev)

card = c.c_int32()
proto = c.c_uint32()
ok(l.SCardConnect(ctx, reader, 2, 3, c.byref(card), c.byref(proto)))


def apdu(ins, p1=0, data=b""):
    m = (
        bytes([0 if ins == 164 else 128, ins, p1, 0, 0])
        + (len(data).to_bytes(2, "big") + data if data else b"")
        + b"\0\0"
    )
    pci = (c.c_uint32 * 2)(proto.value, 8)
    resp = c.create_string_buffer(65538)
    ln = c.c_uint32(len(resp))
    ok(l.SCardTransmit(card, pci, m, len(m), None, resp, c.byref(ln)))
    raw = resp.raw[: ln.value]
    return raw[:-2], raw[-2:].hex()


def select():
    data, sw = apdu(164, 4, bytes.fromhex("A0000006472F0001"))
    assert sw == "9000", (data, sw)


if args.check_composite:
    select()
    response, sw = apdu(16, 0, b"\x04")
    assert sw == "9000" and response[0] == 0
    ccid_info = cbor.decode(response[1:])
    assert all(a[k] == ccid_info[k] for k in (1, 3, 4, 10, 14))
    print("Restored HID and CCID GetInfo agree")
    sys.exit(0)


def baseline():
    st = api("status")
    assert not st["waiting_for_up"]
    select()
    data, sw = apdu(16, 0, b"\x04")
    assert sw == "9000" and data[0] == 0, (sw, data[:8])
    cp = cbor.decode(data[1:])
    hid = cbor.decode(dev.call(h.CTAPHID.CBOR, bytes([4]))[1:])
    md = api("metadata")["authenticatorGetInfo"]
    print(
        st["build"],
        st["gpio_button"],
        st["up_mode"],
        st["usb_profile"],
        st["authenticator"]["resident_keys"],
    )
    print(
        "HID/CCID GetInfo",
        len(data),
        cp[14],
        [x["alg"] for x in cp[10]],
        "differences",
        [k for k in set(cp) | set(hid) if cp.get(k) != hid.get(k)],
    )
    assert {k: v for k, v in cp.items() if k not in (25, 30)} == {
        k: v for k, v in hid.items() if k not in (25, 30)
    }
    assert (
        cp[10] == md["algorithms"]
        and cp[3].hex() == md["aaguid"]
        and cp[14] == md["firmwareVersion"]
    )
    assert cp[1] == md["versions"] and cp[4] == md["options"]
    print("metadata parity OK", flush=True)


st = api("status")
assert st["build"]["source_sha256"] == args.isolated_source
assert st["credential_management"] == "full" and api("credentials")["total"] == 0
assert st["usb_profile"] == "composite" and st["up_mode"] == "interactive"
baseline()
assert (
    st["build"].get("fndsa_self_check")
    and st["up_mode"] == "interactive"
    and not st["waiting_for_up"]
)

select()


def ccid(m):
    data, sw = apdu(16, 128, m)
    end = time.monotonic() + 10
    while sw == "9100":
        assert time.monotonic() < end
        time.sleep(0.04)
        data, sw = apdu(17)
    assert sw == "9000", sw
    return data


def approve(transport, message):
    channel = dev._channel_id.to_bytes(4, "big") if transport == "HID" else b""
    digest = hashlib.sha256(channel + message).hexdigest()
    api(f"qualification/touch?session={args.session}&transport={transport}&digest={digest}", True)


def command(transport, cmd, body, expected=0):
    m = bytes([cmd]) + cbor.encode(body)
    with ThreadPoolExecutor(1) as pool:
        started = time.monotonic()
        result = pool.submit(
            ccid if transport == "CCID" else lambda v: dev.call(h.CTAPHID.CBOR, v), m
        )
        while not result.done() and time.monotonic() - started < 4:
            if api("status")["waiting_for_up"]:
                approve(transport, m)
                break
            time.sleep(0.025)
        raw = result.result(10)
        assert raw[0] == expected, (transport, cmd, raw[0], expected)
        if expected:
            return None
        print(
            transport,
            cmd,
            len(raw),
            round((time.monotonic() - started) * 1000),
            "ms",
            flush=True,
        )
        return cbor.decode(raw[1:])


def verify_assertion(key, message, signature):
    def valid(sig):
        if key[3] == -7:
            try:
                ES256(key).verify(message, sig)
                return True
            except InvalidSignature:
                return False
        assert key[1] == 7 and key[3] in (-59, -60)
        result = subprocess.run(
            [verifier, str(key[3]), key[-1].hex(), message.hex(), sig.hex()],
            timeout=5,
        )
        if result.returncode not in (0, 1):
            result.check_returncode()
        return result.returncode == 0

    assert valid(signature), "invalid assertion signature"
    corrupted = bytes([signature[0] ^ 1]) + signature[1:]
    assert not valid(corrupted), "accepted corrupted signature"


for alg in (-7, -59, -60):
    for make, get in [("HID", "CCID"), ("CCID", "HID")]:
        rp = "qual.fidont.test"
        m = command(
            make,
            1,
            {
                1: os.urandom(32),
                2: {"id": rp},
                3: {"id": os.urandom(16), "name": "qualification"},
                4: [{"alg": alg, "type": "public-key"}],
                7: {"rk": False},
            },
        )
        auth = m[2]
        assert auth[:32] == hashlib.sha256(rp.encode()).digest() and auth[32] & 1
        n = int.from_bytes(auth[53:55], "big")
        cred = auth[55 : 55 + n]
        key = cbor.decode(auth[55 + n :])
        assert key[3] == alg
        challenge = os.urandom(32)
        a = command(
            get, 2, {1: rp, 2: challenge, 3: [{"type": "public-key", "id": cred}]}
        )
        assert a[2][:32] == auth[:32] and a[2][32] & 1 and len(a[3]) > 0
        verify_assertion(key, a[2] + challenge, a[3])
        print(alg, make, "->", get, "verified, corruption rejected, signature bytes", len(a[3]), flush=True)
assert api("status")["authenticator"]["resident_keys"] == 0
assert api("credentials")["total"] == 0
rp = "resident.qual.fidont.test"
user = os.urandom(16)


for transport in ["HID", "CCID"]:
    m = command(
        transport,
        1,
        {
            1: os.urandom(32),
            2: {"id": rp},
            3: {"id": user, "name": "qualification"},
            4: [{"alg": -7, "type": "public-key"}],
            7: {"rk": True},
        },
    )
    auth = AuthenticatorData(m[2])
    cred = auth.credential_data.credential_id
    entries = api("credentials")
    assert entries["total"] == 1 and entries["credentials"][0]["id"] == cred.hex()
    print(transport, "single resident entry confirmed")
def restart_candidate():
    global dev, ct, reader
    ok(l.SCardDisconnect(card, 0))
    dev.close()
    ssh = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8"]
    if args.identity_file:
        ssh.extend(["-i", args.identity_file])
    subprocess.run(ssh + ["--", args.restart_host, "sudo", "-n", "systemctl", "restart",
                          "fidont-qualification-" + args.session], check=True, timeout=25)
    deadline = time.monotonic() + 20
    while True:
        time.sleep(1)
        try:
            status = api("status")
            if (status["build"]["source_sha256"] == args.isolated_source
                    and status["credential_management"] == "full"
                    and status["hid_connected"] and status["ccid_connected"]):
                break
        except OSError:
            pass
        if time.monotonic() > deadline:
            raise TimeoutError("Qualification service did not return")
    time.sleep(2)
    (descriptor,) = [x for x in h.list_descriptors() if x.product_name == product
                     and x.vid == d.vid and x.pid == d.pid]
    dev = h.CtapHidDevice(descriptor, h.open_connection(descriptor))
    ct = Ctap2(dev)
    reader = find_reader()
    ok(l.SCardConnect(ctx, reader, 2, 3, c.byref(card), c.byref(proto)))
    select()


def check_resident(label, visible):
    for transport in ("HID", "CCID"):
        for discovery in (False, True):
            challenge = os.urandom(32)
            body = {1: rp, 2: challenge}
            if not discovery:
                body[3] = [{"type": "public-key", "id": cred}]
            result = command(transport, 2, body, expected=0 if visible else 0x2E)
            if visible:
                assert result[2][:32] == hashlib.sha256(rp.encode()).digest()
                assert result[2][32] & 1
                if discovery:
                    assert result[1]["id"] == cred and result[4]["id"] == user
                ES256(auth.credential_data.public_key).verify(result[2] + challenge, result[3])
        print(label, transport, "allow-list and discovery passed", flush=True)


check_resident("active", True)
for action in ("disable", "enable", "delete"):
    entries = api("credentials")
    assert entries["total"] == 1 and entries["credentials"][0]["id"] == cred.hex()
    result = api(
        f"credentials?id={cred.hex()}&action={action}&revision={entries['revision']}",
        True,
    )
    assert result["changed"]
    assert result["list"]["disabled"] == int(action == "disable")
    assert result["list"]["total"] == int(action != "delete")
    check_resident(action, action == "enable")
    if action != "delete":
        restart_candidate()
        entries = api("credentials")
        assert entries["total"] == 1 and entries["disabled"] == int(action == "disable")
        assert entries["credentials"][0]["id"] == cred.hex()
        check_resident(action + " after restart", action == "enable")


def wait():
    deadline = time.monotonic() + 4
    while not api("status")["waiting_for_up"]:
        assert time.monotonic() < deadline
        time.sleep(0.05)


def reset(kind):
    select()
    with ThreadPoolExecutor(1) as pool:
        hid = pool.submit(ct.selection)
        wait()
        assert apdu(16, 128, b"\x0b") == (b"\x01", "9100")
        if kind == "select":
            select()
        else:
            ok(l.SCardDisconnect(card, 2))
        time.sleep(0.15)
        assert api("status")["waiting_for_up"] and not hid.done()
        approve("HID", bytes([11]))
        hid.result(5)
        time.sleep(0.25)
        assert not api("status")["waiting_for_up"]
        print(kind, "HID ownership OK", flush=True)


assert api("status")["build"].get("fndsa_self_check")
reset("select")
reset("poweroff")

dev.close()
ok(l.SCardReleaseContext(ctx))
