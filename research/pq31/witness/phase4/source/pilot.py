"""Guardian Witness, two-person offline exercise. Synthetic inputs only."""
import getpass, json, re, secrets, sqlite3, sys
from pathlib import Path
from contextlib import closing
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

DOMAIN=b"Guardian-independent-pilot-v1\0"
ZERO="0"*64
def need(ok):
    if not ok:
        raise ValueError("check failed")

def valid(x):
    return type(x) is str and re.fullmatch('[0-9a-f]{64}',x) is not None

def fresh():
    return secrets.token_hex(32)

def pub(k):
    return k.public_key().public_bytes_raw().hex()

def wire(obj):
    return json.dumps(obj,sort_keys=True,separators=(',',':')).encode('ascii')

def sign(key,body):
    return [body,key.sign(DOMAIN+wire(body)).hex()]

def verify(pin,packet):
    need(type(packet) is list and len(packet)==2)
    obj,sig=packet
    need(type(obj) is dict and type(sig) is str and len(sig)==128)
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(pin)).verify(bytes.fromhex(sig),DOMAIN+wire(obj))
    return obj

def send(packet):
    print(wire(packet).decode(),flush=True)

def read():
    data=input()
    need(len(data)<4096 and data.isascii())
    obj=json.loads(data)
    need(wire(obj).decode()==data)
    return obj

def ask_pin(label):
    print("Enter authenticated "+label+" public key")
    value=input().strip()
    need(valid(value))
    return value

def owner():
    key=Ed25519PrivateKey.generate()
    actor=pub(key)
    print("Owner public key",actor,flush=True)
    pin=ask_pin("keeper")
    need(pin!=actor)
    ctx=dict(owner=actor,keeper=pin,run=fresh())
    prev=ZERO
    values=[]
    for n in (1,2):
        d=fresh()
        values.append(d)
        send(sign(key,dict(ctx,op="append",n=n,prev=prev,digest=d)))
        need(verify(pin,read())==dict(ctx,op="stored",n=n,digest=d,authority="NONE"))
        prev=d
        print("Verified signed acknowledgment",n,flush=True)
    print("Wait for keeper restart. Press Enter once the same keeper key is confirmed.",flush=True)
    need(input()=="")
    nonce=fresh()
    send(sign(key,dict(ctx,op="read",challenge=nonce)))
    head=verify(pin,read())
    need(head==dict(ctx,op="head",n=2,digest=values[1],challenge=nonce,authority="NONE"))
    for pos in (2,1):
        # Each row represents three agreeing test replicas at the given position.
        if pos<head["n"]:
            result="HOLD_ROLLBACK"
        elif pos==head["n"] and values[pos-1]==head["digest"]:
            result="MATCH_EVIDENCE_ONLY"
        else:
            result="HOLD_CONFLICT"
        print("Simulated replicas at",pos,result)
    print("NO EXECUTION AUTHORITY. Administrative independence requires separate evidence.")

def respond(db,key,actor,packet):
    req=verify(actor,packet)
    need(valid(req.get("run")))
    ctx=dict(owner=actor,keeper=pub(key),run=req["run"])
    with db:
        db.execute("BEGIN IMMEDIATE")
        last=db.execute("select n,digest,epoch from journal order by n desc limit 1").fetchone()
        n,digest,epoch=last or (0,ZERO,ctx["run"])
        need(ctx["run"]==epoch)
        if req.get("op")=="append":
            d=req.get("digest")
            need(n<2 and valid(d) and d not in (ZERO,digest) and type(req.get("n")) is int)
            need(req==dict(ctx,op="append",n=n+1,prev=digest,digest=d))
            db.execute("insert into journal values (?,?,?)",(n+1,d,epoch))
            reply=dict(ctx,op="stored",n=n+1,digest=d,authority="NONE")
        else:
            q=req.get("challenge")
            need(n==2 and valid(q) and req==dict(ctx,op="read",challenge=q))
            db.execute("insert into used values (?)",(q,))
            reply=dict(ctx,op="head",n=n,digest=digest,challenge=q,authority="NONE")
    return sign(key,reply)

def keeper(new):
    need(sys.stdin.isatty())
    folder=Path("keeper-private")
    pem=folder/"temporary.pem"
    dbfile=folder/"pilot.db"
    if new:
        actor=ask_pin("owner")
        key=Ed25519PrivateKey.generate()
        need(actor!=pub(key))
        phrase=getpass.getpass("New disposable local test passphrase (12+ chars): ").encode()
        need(len(phrase)>=12 and phrase==getpass.getpass("Repeat locally: ").encode())
        folder.mkdir(mode=0o700)
        pem.write_bytes(key.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.PKCS8,ser.BestAvailableEncryption(phrase)))
        with closing(sqlite3.connect(dbfile)) as db:
            db.execute("create table journal(n integer primary key,digest text unique,epoch text)")
            db.execute("create table used(challenge text primary key)")
            db.execute("create table pins(actor text,keeper text)")
            db.execute("insert into pins values(?,?)",(actor,pub(key)))
            db.commit()
    else:
        need(pem.is_file() and dbfile.is_file())
        key=ser.load_pem_private_key(pem.read_bytes(),getpass.getpass("Local test passphrase: ").encode())
    with closing(sqlite3.connect(dbfile.resolve().as_uri()+"?mode=rw",uri=True)) as db:
        [(actor,pin)]=db.execute("select actor,keeper from pins").fetchall()
        need(pin==pub(key) and valid(actor) and actor!=pin)
        count=db.execute("select count(*) from journal").fetchone()[0]
        need(count==(0 if new else 2))
        print("Keeper public key",pin,"stored rows",count,flush=True)
        for _ in range(2 if new else 1):
            request=read()
            need(request[0]["op"]==("append" if new else "read"))
            send(respond(db,key,actor,request))
        print("Keeper process exiting. Keep local files private.")

if __name__=="__main__":
    try:
        need(len(sys.argv)==2 and sys.argv[1] in ("owner","new","resume"))
        if sys.argv[1]=="owner":
            owner()
        else:
            keeper(sys.argv[1]=="new")
    except (ValueError,TypeError,KeyError,IndexError,EOFError,OSError,InvalidSignature,sqlite3.Error,RecursionError,KeyboardInterrupt):
        sys.exit("HOLD. Incomplete run or failed check. Do not silently re-enroll.")
