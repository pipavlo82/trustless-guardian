# Guardian V3 boundary research

Status: research candidate. Production HOLD.

Guardian puts a broker between a bounded agent and a protected operation. The
Windows research route authenticates the named-pipe client through its OS token and
a signed peer assertion. The adapter validates a signed grant against configured
issuer, actor, instance, resource, scope, policy and request bindings before the
registry reserves its identity. The key is authenticated issuer namespace and
grant ID. The execution ID identifies an attempt.

```text
Windows/AppContainer peer -> authenticated v03 pipe -> grant verifier -> registry
                                                   -> broker capability -> effect
                                                            observed outcome -> local witness -> signed receipt
```

`guardian/ipc.py`, `guardian/ipc_v03.py`, `guardian/hardened.py`,
`guardian/dispatch.py`, `guardian/integration_v3.py` and `tools/v03_worker.py`
are the primary paths to review. The scoped file worker uses its own journal
and checks file identity and bytes. The portable example stores its synthetic
effect and idempotency record in a single SQLite transaction. Admission, file
effect and witness state occupy distinct transaction boundaries.

RC3 Docker recovery and ExternalCheckpointGate remain separate historical research
paths. Resonance remains an unchanged input producer. Preserve the broker's
authority when adapting these interfaces.
