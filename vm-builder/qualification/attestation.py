"""Validate FIDOnt test evidence from one runner and bus. Requires fido2 and cryptography with ML-DSA."""
import base64
import csv
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from fido2 import cbor

ALGS = {-7, -35, -36, -47, -267, -268, -8, -53, -48, -49, -50, -56, -57, -59, -60, -257}
PQ = {-48, -49, -50, -56, -57, -59, -60}
RP = hashlib.sha256(b'touchly2.attestation.invalid').digest()
ROOTS = {'5f468ea04120261ba2707989b83b8eaf40ce690a51f2a2ac13e28a988497c1f2',
         '8e0e85e2993df8e825419037eb35a6238ec049fa8a9464b23fe0a64c609a86ab'}
PI_ROOT = 'c013639a55f4c27c9bc315d2e1ec43fdbcbc70d16b5f549c5c70f048ea823dec'


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def decode(s):
    return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))


def verify(md, rows, runner, bus):
    require(runner in ('reference', 'rust', 'physical') and bus in ('hid', 'ccid'), 'source')
    info = md['authenticatorGetInfo']
    guid = bytes.fromhex(info['aaguid'])
    require(len(guid) == 16 and {a['alg'] for a in info['algorithms']} == ALGS, 'GetInfo')
    require(md['attestationTypes'] == ['basic_full'] and
            info['attestationFormats'] == md['attestationFormats'] == ['mtc', 'packed'], 'profile')
    roots = [x509.load_der_x509_certificate(decode(s)) for s in md['attestationRootCertificates']]
    pins = ROOTS if runner != 'physical' else {PI_ROOT, '5f468ea04120261ba2707989b83b8eaf40ce690a51f2a2ac13e28a988497c1f2'}
    require(len(roots) == 2 and {r.fingerprint(hashes.SHA256()).hex() for r in roots} == pins, 'issuer pins')
    anchors = md['mtcTrustAnchors']
    for name, anchor in zip(('mtc_batch', 'enterprise_mtc'), anchors, strict=True):
        digest = hashlib.sha256(json.dumps(anchor, sort_keys=True).encode()).hexdigest()
        expected = {'mtc_batch': '3f0cb95ab9e4f61ca07e6a8036811300f65c34b8fc00f6a52857cbf59c1d6909',
                    'enterprise_mtc': 'e1fbd9ee57d945885b9032b620d9b7e9100773a311d178942acc9f1eccdfd61b'}
        require(digest == expected[name], 'MTC inventory')
    seen, challenges, ids, results = set(), set(), set(), []
    now = datetime.now(timezone.utc)
    for source, transport, alg, pref, nonce, response in rows:
        require((source, transport) == (runner, bus), 'runner or transport')
        require(alg in ALGS and pref in ('default', 'packed', 'mtc', 'none'), 'selection')
        challenge, raw = bytes.fromhex(nonce), bytes.fromhex(response)
        require(len(challenge) == 32 and challenge not in challenges, 'repeated challenge')
        challenges.add(challenge)
        require((alg, pref) not in seen, 'duplicate')
        seen.add((alg, pref))
        require(raw[:1] == b'\x00', f'{alg} {pref} exchange failed')
        obj = cbor.decode(raw[1:])
        auth, fmt, statement = obj[2], obj[1], obj[3]
        require(fmt == (('mtc' if alg in PQ else 'packed') if pref == 'default' else pref), 'format fallback')
        require(auth[:32] == RP and auth[32] & 65 == 65, 'RP or flags')
        end = 55 + int.from_bytes(auth[53:55], 'big')
        require(55 < end < len(auth) and cbor.decode(auth[end:])[3] == alg, 'credential key')
        ids.add(hashlib.sha256(auth[55:end]).digest())
        msg = auth + challenge
        if fmt == 'none':
            require(statement == {}, 'nonempty none')
        else:
            require(auth[37:53] == guid, 'AAGUID')
            if fmt == 'packed':
                cert, = statement['x5c']
                leaf = x509.load_der_x509_certificate(cert)
                issuer, = [r for r in roots if r.subject == leaf.issuer]
                leaf.verify_directly_issued_by(issuer)
                for c in (leaf, issuer):
                    require(c.not_valid_before_utc <= now <= c.not_valid_after_utc, 'validity')
                require(not leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca, 'CA leaf')
                pk = leaf.public_key()
            else:
                anchor, ref = anchors[0], statement['mtcCert']
                require(ref['caId'] == decode(anchor['caId']) and ref['serial'] not in anchor['revokedSerials'], 'MTC reference')
                entry, = [k for k in anchor['batchKeys'] if k['serial'] == ref['serial']]
                require(entry['notBefore'] <= now.timestamp() <= entry['notAfter'], 'MTC validity')
                key = cbor.decode(decode(entry['coseKey']))
                require(key[3] == -50, 'MTC COSE key')
                pk = mldsa.MLDSA87PublicKey.from_public_bytes(key[-1])
            if fmt == 'packed' and alg not in PQ:
                require(statement['alg'] == -36 and isinstance(pk.curve, ec.SECP521R1), 'expected ES512')
                pk.verify(statement['sig'], msg, ec.ECDSA(hashes.SHA512()))
            else:
                require(statement['alg'] == -50 and isinstance(pk, mldsa.MLDSA87PublicKey), 'expected ML-DSA-87')
                pk.verify(statement['sig'], msg)
        results.append([runner, bus, alg, pref, fmt, statement.get('alg',''), len(raw), 'verified' if fmt != 'none' else 'empty'])
    require(len(seen) == len(ids) == 64, 'incomplete matrix or repeated credential ID')
    return results


if __name__ == '__main__':
    folder = Path(sys.argv[1])
    require((folder / 'status').read_text().strip() == 'captured', 'unfinished fixture')
    output = []
    for runner in ('rust', 'reference'):
        for bus in ('hid', 'ccid'):
            name = folder / f'{runner}-{bus}'
            rows = [json.loads(line) for line in name.with_suffix('.ndjson').read_text().splitlines()]
            output.extend(verify(json.loads(name.with_suffix('.json').read_text()), rows, runner, bus))
    writer = csv.writer(sys.stdout)
    writer.writerow(['runner', 'bus', 'COSE', 'preference', 'format', 'signature COSE', 'bytes', 'result'])
    writer.writerows(output)
