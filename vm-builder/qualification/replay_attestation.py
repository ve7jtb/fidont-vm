"""Replay an existing 64-case guest transcript with intentional faults."""
from copy import deepcopy
from pathlib import Path
import json
import sys

from cryptography.exceptions import InvalidSignature
from fido2 import cbor
from attestation import verify


def replay(path):
    md = json.loads(path.with_suffix('.json').read_text())
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    runner, bus = rows[0][:2]
    verify(md, rows, runner, bus)

    def reject(label, data, trials):
        try:
            verify(data, trials, runner, bus)
        except (ValueError, InvalidSignature):
            return
        raise AssertionError('Accepted ' + label)

    reject('missing case', md, rows[:-1])
    reject('duplicate', md, rows + [rows[0]])
    for key in ('attestationTypes', 'attestationRootCertificates', 'mtcTrustAnchors'):
        reject(key, {**md, key: []}, rows)
    for fmt in ('packed', 'mtc', 'none'):
        trial = deepcopy(rows)
        row = next(r for r in trial if r[3] == fmt)
        obj = cbor.decode(bytes.fromhex(row[5])[1:])
        if fmt == 'none':
            obj[3]['alg'] = -36
        else:
            sig = bytearray(obj[3]['sig'])
            sig[-1] ^= 1
            obj[3]['sig'] = bytes(sig)
        row[5] = '00' + cbor.encode(obj).hex()
        reject(fmt + ' statement', md, trial)
    for index, value in [(0, 'wrong'), (1, 'wrong'), (4, '00' * 32), (5, '')]:
        trial = deepcopy(rows)
        trial[0][index] = value
        reject('row field ' + str(index), md, trial)
    print(path.name, '12 negative controls passed')


if __name__ == '__main__':
    for name in sys.argv[1:]:
        replay(Path(name))
