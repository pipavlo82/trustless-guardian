"""Execution-time exception boundary, not an authorization policy or transport."""

def dispatch(broker,raw,principal,now,hook=lambda *a:None):
    """Caller must authenticate first. A backend exception cannot prove no write.

    Preserve normal native broker decisions. Do not catch process termination or
    invent a response on missing transport output. Authentication is not authority.
    """
    try:return broker.execute(raw,principal,now,hook)
    except Exception:
        return {'status':'UNVERIFIABLE','decision':'DENY','scope':None,
                'reason':'DISPATCH_OUTCOME_UNCERTAIN','execution':'RECOVERY_REQUIRED',
                'retry_permitted':False,'failure_stage':'DISPATCH_UNKNOWN'}  # V04 dispatch_uncertainty


def dispatch_v03(adapter, raw, peer, request_id, crash_point=None):
    """Single v03 dispatch route used by the authenticated named-pipe server.

    A peer attestation and request id are mandatory.  This function never
    routes v03 bytes to the v02 broker, a caller callback, or a direct effect
    service.  Adapter failures remain an unverifiable outcome.
    """
    if not isinstance(peer, dict) or not isinstance(request_id, str) or not request_id:
        return {'schema':'guardian.ipc-response.v03','status':'REJECTED','reason':'DISPATCH_V03_CONTEXT','operation_id':None,'authorization_identity':None,'receipt':None}
    try:
        return adapter.execute(raw, peer, request_id, crash_point=crash_point)
    except Exception as exc:
        from .integration_v3 import SimulatedCrash
        if crash_point is not None and isinstance(exc, SimulatedCrash):
            raise
        return {'schema':'guardian.ipc-response.v03','status':'HOLD','reason':'DISPATCH_V03_OUTCOME_UNKNOWN',
                'operation_id':None,'authorization_identity':None,'receipt':None,
                'failure_type':type(exc).__name__}


def dispatch_recovery_v03(adapter, raw, peer, challenge, os_actor):
    if adapter is None:
        return {'schema':'guardian.ipc-response.v03','status':'HOLD','reason':'V03_NOT_CONFIGURED',
                'operation_id':None,'authorization_identity':None,'receipt':None}
    return adapter.recover(raw, peer, challenge, os_actor)
