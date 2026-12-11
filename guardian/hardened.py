"""v02 broker: separate AppContainer, held directory/file identities, durable intent."""
import base64
import ctypes as c
from ctypes import wintypes as w
from contextlib import ExitStack
from pathlib import Path
import time
from . import windows as win
from .broker import LockedFile, FILEINFO
from .recovery import Journal
from .policy import evaluate, parse, canonical, digest
from .evidence import seal
from .ipc import envelope


class Directory:
    def __init__(self,path,identity=None):
        self.handle=win.api(win.k,'CreateFileW',w.HANDLE,w.LPCWSTR,w.DWORD,w.DWORD,win.P,w.DWORD,w.DWORD,w.HANDLE)(
            str(path),0x80,3,None,3,0x02000000|0x00200000,None)
        if self.handle==c.c_void_p(-1).value:raise c.WinError(c.get_last_error())
        try:
            info=FILEINFO();win.check(win.api(win.k,'GetFileInformationByHandle',w.BOOL,w.HANDLE,c.POINTER(FILEINFO))(self.handle,c.byref(info)))
            self.identity=[info.volume,info.index_high,info.index_low]
            if info.attributes & 0x400 or not info.attributes & 0x10:raise ValueError('DIRECTORY_REPARSE')
            if identity is not None and self.identity!=identity:raise ValueError('DIRECTORY_IDENTITY')  # V02 directory_identity
        except Exception:self.close();raise
    def close(self):
        if self.handle:win.close(self.handle);self.handle=None
    def __enter__(self):return self
    def __exit__(self,*_):self.close()


def refusal(reason,status='REFUTED'):
    return {'status':status,'decision':'DENY','reason':reason,'scope':None,'execution':'NOT_EXECUTED'}


class HardenedBroker:
    def __init__(self,config):
        self.config=config;self.root=Path(config['root']);self.stack=ExitStack()
        self.v3_adapter=None
        token=win.token_info()
        if (not token['appcontainer'] or token['appcontainer_sid']!=config['broker_sid']
            or token['elevated'] or token['capability_count'] or token['integrity_sid']!='S-1-16-4096'):
            raise PermissionError('BROKER_IDENTITY')
        try:
            for name in ('.','secure','journal'):
                self.stack.enter_context(Directory(self.root/name,config['directories'][name]))
            if config.get('v3',{}).get('enabled'):
                self._configure_v3(config['v3'])
        except Exception:self.stack.close();raise
    def close(self):self.stack.close()

    @staticmethod
    def _v3_bytes(value):
        if not isinstance(value,str) or not value:
            raise ValueError('V3_KEY_ENCODING')
        try:return base64.urlsafe_b64decode(value + '='*((4-len(value)%4)%4))
        except Exception as exc:raise ValueError('V3_KEY_ENCODING') from exc

    def _configure_v3(self, cfg):
        from .integration_v3 import FileEffectService, GrantVerifier, Receipt, V3Adapter, Witness
        from nacl.signing import SigningKey
        issuer_verify=self._v3_bytes(cfg['issuer_verify_key'])
        client_verify=self._v3_bytes(cfg['client_verify_key'])
        if cfg.get('key_root'):
            key_root=Path(cfg['key_root'])
            read_seed=lambda name:(key_root/name).read_bytes()
        else:
            # Compatibility for disposable in-process fixtures only.  A real
            # worker must use broker-only key files, never JSON config secrets.
            read_seed=lambda name:self._v3_bytes(cfg['%s_signing_key'%name])
        broker_key=SigningKey(read_seed('broker'))
        witness_key=SigningKey(read_seed('witness'))
        receipt_key=SigningKey(read_seed('receipt'))
        state=Path(cfg['state_root']);state.mkdir(parents=True,exist_ok=True)
        effect=FileEffectService(state/'effect.sqlite',self.root/'secure/resource.txt',cfg['resource'],bytes(broker_key.verify_key))
        witness=Witness(state/'witness.sqlite',witness_key)
        receipt=Receipt(receipt_key)
        verifier=GrantVerifier(issuer_verify,issuer_namespace=cfg['issuer_namespace'],now=int(cfg.get('now',time.time())),
            instance_id=cfg['instance_id'],actor=cfg['actor'],policy_digest=cfg['policy_digest'],resource=cfg['resource'],
            scope=cfg['scope'],policy_version=cfg['policy_version'],before_sha256=cfg['before_sha256'],
            action=cfg.get('action','replace_utf8'),clock=None if 'now' in cfg else time.time,
            revoked_at=cfg.get('revoked_at'))
        self.v3_adapter=V3Adapter(state/'registry',issuer_verify,client_verify,cfg['client_id'],broker_key,witness,effect,receipt,
            now=int(cfg.get('now',time.time())),verifier=verifier)

    def execute_v03(self,raw,peer,request_id,crash_point=None):
        if self.v3_adapter is None:
            return refusal('V03_NOT_CONFIGURED','UNVERIFIABLE')
        from .dispatch import dispatch_v03
        return dispatch_v03(self.v3_adapter,raw,peer,request_id,crash_point)
    def execute(self,raw,principal,now,hook=lambda *a:None):
        # v02 is frozen historical evidence only; no protected execution may
        # enter through this legacy interface after the v03 cutover.
        return refusal('LEGACY_PATH_DISABLED','UNVERIFIABLE')
        cfg=self.config;stage='NOT_STARTED'
        try:request=envelope(raw,cfg['policy_sha256'])
        except (ValueError,TypeError,UnicodeError,RecursionError):return refusal('IPC_SCHEMA')
        try:
            with LockedFile(self.root/'secure/policy.json') as pf, LockedFile(self.root/'secure/resource.txt',True) as rf:
                policy_raw=pf.read();policy=parse(policy_raw);before=rf.read()
                if digest(policy_raw)!=cfg['policy_sha256'] or policy_raw!=canonical(policy):return refusal('POLICY_CHANGED')  # V02 policy_pin
                if pf.identity!=cfg['policy_identity'] or rf.identity!=cfg['resource_identity']:return refusal('RESOURCE_IDENTITY')  # V02 resource_identity
                journal=Journal(self.root/'journal/operations.sqlite')
                try:
                    rows=journal.recover(before,rf.identity,cfg['policy_sha256'])
                    if any(r['state'] in ('PREPARED','RECOVERY_REQUIRED') for r in rows):return {**refusal('RECOVERY_REQUIRED','UNVERIFIABLE'),'execution':'RECOVERY_REQUIRED','retry_permitted':False}  # V02 recovery_gate
                    used={r['nonce'] for r in rows}
                    decision=evaluate(request,policy,principal,now,digest(before),used)
                    if decision['decision']!='ALLOW':return {**decision,'execution':'NOT_EXECUTED'}  # V02 enforcement
                    intended=request['content'].encode()
                    intent={'request_sha256':digest(canonical(request)),'policy_sha256':cfg['policy_sha256'],
                            'before_sha256':digest(before),'after_sha256':digest(intended),'resource_identity':rf.identity}
                    stage='PREPARING'
                    journal.prepare(request['nonce'],intent)
                    stage='PREPARED'
                    hook('PREPARED',rf,intended)
                    stage='WRITING'
                    rf.replace(intended)
                    stage='WRITTEN'
                    hook('WRITTEN',rf,intended)
                    after=rf.read()
                    if after!=intended:raise OSError('READBACK_MISMATCH')
                    receipt=seal({'profile':'guardian.local-file.v02','request':request,'policy':policy,
                      **intent,'principal':principal,'verification_time':now,'used_nonces':sorted(used),
                      'decision':decision,'before_base64':base64.b64encode(before).decode(),
                      'after_base64':base64.b64encode(after).decode(),'execution':'LOCAL_WRITE_OBSERVED',
                      'external_execution':'UNVERIFIABLE'})
                    stage='COMMITTING'
                    journal.commit(request['nonce'],receipt)
                    stage='COMMITTED'
                    hook('COMMITTED',rf,intended)
                    return {**decision,'execution':'COMMITTED','receipt':receipt}
                finally:journal.close()
        except Exception:  # V04 ordinary_exception_boundary
            if stage!='NOT_STARTED':  # V03 ambiguous_failure
                # A failure can follow a durable intent, partial write, or commit.
                # DENY here is a refusal to certify/retry, never evidence of no write.
                return {**refusal('EXECUTION_OUTCOME_UNCERTAIN','UNVERIFIABLE'),
                        'execution':'RECOVERY_REQUIRED','failure_stage':stage,'retry_permitted':False}
            return refusal('DEPENDENCY_OR_IO_FAILURE','UNVERIFIABLE')
