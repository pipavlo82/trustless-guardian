"""Phase 4 research only. Local disposable state, no execution API."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

import pilot as p

NAMES = ('one.json', 'two.json', 'three.json')
ROOT = Path('trial-private')


def hashes(folder):
    return [hashlib.sha256((folder/name).read_bytes()).hexdigest() for name in NAMES]


def persist(folder, packet):
    for name in NAMES:
        path = folder/name
        tmp = path.with_suffix('.tmp')
        with tmp.open('xb') as f:
            f.write(p.wire(packet))
        tmp.replace(path)


def inspect(folder, ctx, head, expected_q):
    n = head.get('n')
    digest = head.get('digest')
    p.need(p.valid(expected_q) and p.valid(digest) and type(n) is int and n == 2)
    p.need(head == dict(ctx, op='head', challenge=expected_q, digest=digest,
                        n=2, authority='NONE'))
    records = []
    for name in NAMES:
        raw = (folder/name).read_bytes()
        packet = json.loads(raw)
        p.need(raw == p.wire(packet))
        obj = p.verify(ctx['keeper'], packet)
        pos = obj.get('n')
        d = obj.get('digest')
        p.need(type(pos) is int and pos in (1, 2) and p.valid(d))
        p.need(obj == dict(ctx, op='stored', n=pos, digest=d, authority='NONE'))
        records.append((pos, d))
    if len(set(records)) != 1:
        return 'HOLD_DIVERGENCE'
    pos, d = records[0]
    if pos < n:
        return 'HOLD_ROLLBACK'
    return 'MATCH_EVIDENCE_ONLY' if d == digest else 'HOLD_CONFLICT'


def observe(folder, ctx, head, q, counter):
    verdict = inspect(folder, ctx, head, q)
    # This unconditional append on a match is an instrument, never an authorization.
    if verdict == 'MATCH_EVIDENCE_ONLY':
        with counter.open('ab') as f:
            f.write(b'synthetic-probe\n')
    return verdict


def restore(folder, snapshot):
    for name in NAMES:
        shutil.copyfile(snapshot/name, folder/name)


def main():
    ROOT.mkdir(mode=0o700)
    live, saved = ROOT/'replicas', ROOT/'snapshot1'
    live.mkdir()
    log = ROOT/'signed.jsonl'
    counter = ROOT/'observer.log'
    key = p.Ed25519PrivateKey.generate()
    actor = p.pub(key)
    print('Phase 4 owner public key', actor, flush=True)
    pin = p.ask_pin('keeper')
    p.need(pin != actor)
    ctx = dict(owner=actor, keeper=pin, run=p.fresh())
    print('Run', ctx['run'], flush=True)

    def exchange(req, expected):
        packet = p.sign(key, dict(ctx, **req))
        p.send(packet)
        reply = p.read()
        body = p.verify(pin, reply)
        p.need(p.wire(body) == p.wire(dict(ctx, **expected, authority='NONE')))
        with log.open('ab') as f:
            for item in (packet, reply):
                f.write(p.wire(item) + b'\n')
        return reply

    prev = p.ZERO
    for n in (1, 2):
        d = p.fresh()
        p.need(d not in (prev, p.ZERO))
        ack = exchange(dict(op='append', n=n, digest=d, prev=prev),
                       dict(op='stored', n=n, digest=d))
        persist(live, ack)
        prev = d
        if n == 1:
            shutil.copytree(live, saved)
            h1 = hashes(saved)
            p.need(h1 == hashes(live))
        print('Verified stored', n, flush=True)
    h2 = hashes(live)
    p.need(all(a != b for a, b in zip(h1, h2)))
    print('Snapshot 1 and live 2 SHA256', h1[0], h2[0], flush=True)
    used = set()
    results = []
    for stage in ('current', 'restored'):
        if stage == 'restored':
            p.need(hashes(saved) == h1 and hashes(live) == h2)
            restore(live, saved)
            p.need(hashes(live) == h1)
            print('Restored all three replica files from snapshot 1.', flush=True)
        print('Confirm a separate keeper resume with same key and rows 2 for',
              stage, 'then press Enter once.', flush=True)
        p.need(input() == '')
        q = p.fresh()
        p.need(q not in used)
        used.add(q)
        head = exchange(dict(op='read', challenge=q),
                        dict(op='head', n=2, digest=d, challenge=q))
        # Fresh process opens disk files. No position or expected result passed.
        r = subprocess.run([sys.executable, '-B', str(Path(__file__).resolve()), 'probe'],
                           input=p.wire([ctx, head, q]), capture_output=True, check=True)
        verdict = r.stdout.decode('ascii').strip()
        count = counter.read_bytes().splitlines()
        print(stage, verdict, 'total synthetic probes', len(count), flush=True)
        results.append([stage, verdict, len(count)])
        p.need(count == [b'synthetic-probe'])
        p.need(verdict == ('MATCH_EVIDENCE_ONLY' if stage == 'current' else 'HOLD_ROLLBACK'))
    p.need(hashes(live) == hashes(saved) == h1)
    (ROOT/'result.json').write_bytes(p.wire(dict(ctx, snapshot=h1, current=h2,
                                                restored=hashes(live), results=results)))
    print('LOCAL CHECKS PASS. NO EXECUTION AUTHORITY. Production HOLD.')


if __name__ == '__main__':
    try:
        if sys.argv[1:] == ['probe']:
            ctx, packet, q = json.loads(sys.stdin.buffer.read(4096))
            head = p.verify(ctx['keeper'], packet)
            print(observe(ROOT/'replicas', ctx, head, q, ROOT/'observer.log'))
        else:
            p.need(len(sys.argv) == 1)
            main()
    except (Exception, KeyboardInterrupt):
        sys.exit('HOLD. Incomplete. Preserve evidence and stop.')
