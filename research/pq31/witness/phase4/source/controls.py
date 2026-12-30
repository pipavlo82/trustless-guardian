"""Negative controls on synthetic data and a positive counter sensitivity control."""
from pathlib import Path
from tempfile import TemporaryDirectory
import owner4 as o
import pilot as p


def check(condition):
    if not condition:
        raise ValueError('Control failed')


with TemporaryDirectory() as d:
    folder = Path(d)
    count = folder/'counter'
    a,b = [p.Ed25519PrivateKey.generate() for _ in range(2)]
    ctx = dict(owner=p.pub(a), keeper=p.pub(b), run=p.fresh())
    q, d1, d2 = p.fresh(), p.fresh(), p.fresh()
    head = dict(ctx, op='head', challenge=q, authority='NONE', n=2, digest=d2)
    def ack(n,d):
        return p.sign(b,dict(ctx,op='stored',authority='NONE',n=n,digest=d))
    def probe(packet):
        return o.observe(folder,ctx,p.verify(ctx['keeper'],packet),q,count)
    normal = p.sign(b,head)
    def trial(name, wanted, packet=normal):
        try:
            got = probe(packet)
        except (ValueError, FileNotFoundError, p.InvalidSignature):
            got = 'REJECT'
        check(got == wanted and not count.exists())
        print(name, got)
    o.persist(folder,ack(1,d1))
    trial('old replicas','HOLD_ROLLBACK')
    path = folder/o.NAMES[0]
    path.write_bytes(p.wire(ack(2,d2)))
    trial('partial restore','HOLD_DIVERGENCE')
    o.persist(folder,ack(2,d1))
    trial('conflicting digest','HOLD_CONFLICT')
    o.persist(folder,ack(2,d2))
    for field,value in [('run',p.fresh()),('challenge',p.fresh()),('owner',p.fresh()),
                        ('keeper',p.fresh()),('authority','OTHER'),('n',2.0),('extra',1)]:
        trial(field,'REJECT',p.sign(b,dict(head,**{field:value})))
    trial('wrong role','REJECT',p.sign(a,head))
    trial('modified head','REJECT',[dict(head,digest=d1),normal[1]])
    path.write_bytes(p.wire(ack(2,d2))+b' ')
    trial('noncanonical replica','REJECT')
    path.unlink()
    trial('missing replica','REJECT')
    o.persist(folder,ack(2,d2))
    for n in (1,2):
        check(probe(normal)=='MATCH_EVIDENCE_ONLY')
        check(len(count.read_bytes().splitlines())==n)
    print('Counter sensitivity PASS. Two matching probes yield two marks. No deduplication.')
