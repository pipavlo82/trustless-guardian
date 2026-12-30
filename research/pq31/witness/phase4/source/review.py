"""Offline transcript review with independently supplied enrollment values."""
import json
import hashlib
import re
import sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature


def require(test):
    if not test:
        raise ValueError('HOLD')


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode('ascii')


def review(folder, owner, keeper, run):
    def valid(s):
        return isinstance(s, str) and re.fullmatch('[0-9a-f]{64}', s)
    require(all(valid(k) for k in (owner, keeper, run)) and owner != keeper)
    ctx = dict(owner=owner, keeper=keeper, run=run)
    keys = [Ed25519PublicKey.from_public_bytes(bytes.fromhex(k)) for k in [owner, keeper]]
    lines = (folder/'signed.jsonl').read_bytes().split(b'\n')
    require(len(lines) == 9 and lines.pop() == b'')
    records = []
    for i, line in enumerate(lines):
        packet = json.loads(line)
        require(type(packet) == list and len(packet) == 2 and line == encode(packet))
        obj, sig = packet
        require(type(obj) == dict and re.fullmatch('[0-9a-f]{128}', sig))
        msg = b'Guardian-independent-pilot-v1\0' + encode(obj)
        keys[i%2].verify(bytes.fromhex(sig), msg)
        try:
            keys[1-i%2].verify(bytes.fromhex(sig), msg)
        except InvalidSignature:
            pass
        else:
            raise ValueError('Wrong key accepted')
        records.append(obj)
    prev = '0'*64
    seen = {prev}
    for i in (0, 2):
        n = i//2 + 1
        d = records[i]['digest']
        require(valid(d) and d not in seen)
        seen.add(d)
        require(encode(records[i]) == encode(dict(ctx, op='append', n=n, digest=d, prev=prev)))
        require(encode(records[i+1]) == encode(dict(ctx, op='stored', n=n, digest=d, authority='NONE')))
        prev = d
    for i in (4, 6):
        q = records[i]['challenge']
        require(valid(q) and q not in seen)
        seen.add(q)
        require(records[i] == dict(ctx, op='read', challenge=q))
        require(encode(records[i+1]) == encode(dict(ctx, op='head', n=2, digest=prev,
                                                    challenge=q, authority='NONE')))
    for sub in ('snapshot1', 'replicas'):
        for name in ('one.json','two.json','three.json'):
            require((folder/sub/name).read_bytes() == lines[1])
    a, b = ([hashlib.sha256(lines[i]).hexdigest()]*3 for i in (1, 3))
    require((folder/'observer.log').read_bytes() == b'synthetic-probe\n')
    result = dict(ctx, snapshot=a, current=b, restored=a,
                  results=[['current','MATCH_EVIDENCE_ONLY',1],['restored','HOLD_ROLLBACK',1]])
    require((folder/'result.json').read_bytes() == encode(result))
    print('8/8 signatures valid, 8/8 opposite roles rejected. Artifacts consistent.')


if __name__ == '__main__':
    review(Path('trial-private'), *sys.argv[1:])
