"""Linux/macOS local rehearsal only. Uses throwaway directories and two PTYs."""
import os
import secrets
import sys
import tempfile
from pathlib import Path
import pexpect

base = Path(__file__).resolve().parent
exe = os.environ.get('TRIAL_PYTHON', sys.executable)
def run(folder, script, *args):
    return pexpect.spawn(exe, ['-B', str(base/script), *args], cwd=str(folder),
                         encoding='ascii', echo=False, timeout=15)


def finished(proc):
    proc.expect(pexpect.EOF)
    out = proc.before
    proc.close()
    if proc.exitstatus != 0:
        raise RuntimeError('Child failed')
    return out


def transfer(a,b):
    a.expect(r'(?m)^\[\{[^\r\n]+\]\r?$')
    b.sendline(a.match.group(0).rstrip('\r'))


def unlock(proc, new):
    proc.expect_exact('passphrase')
    proc.expect_exact(': ')
    proc.sendline(secret)
    if new:
        proc.expect_exact('Repeat locally: ')
        proc.sendline(secret)
    proc.expect(r'Keeper public key ([0-9a-f]{64}) stored rows ([02])')
    return proc.match.groups()


with tempfile.TemporaryDirectory() as root:
    owner = Path(root)/'owner'
    keeper = Path(root)/'keeper'
    owner.mkdir()
    keeper.mkdir()
    secret = secrets.token_hex(24)
    a = run(owner, 'owner4.py')
    a.expect(r'owner public key ([0-9a-f]{64})')
    ak = a.match.group(1)
    b = run(keeper, 'pilot.py', 'new')
    b.expect_exact('owner public key')
    b.sendline(ak)
    bk, count = unlock(b, True)
    if count != '0':
        raise ValueError
    a.sendline(bk)
    a.expect(r'Run ([0-9a-f]{64})')
    epoch = a.match.group(1)
    for i in (1,2):
        transfer(a,b)
        transfer(b,a)
        a.expect_exact('Verified stored '+str(i))
        print('stored',i)
    finished(b)
    for stage in ('current','restored'):
        a.expect_exact(stage+' then press Enter once.')
        b = run(keeper,'pilot.py','resume')
        if unlock(b,False) != (bk,'2'):
            raise ValueError
        a.sendline('')
        transfer(a,b)
        transfer(b,a)
        finished(b)
        a.expect(r'(current|restored) ([A-Z_]+) total synthetic probes (\d+)')
        print(*a.match.groups())
    print(finished(a).strip())
    print(finished(run(owner,'review.py',ak,bk,epoch)).strip())
