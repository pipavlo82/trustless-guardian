# Guardian V3 research threat model

The bounded adversary controls agent requests, attempts and scheduling. The
policy administrator configures the issuer, resource, scope and service identity.
The broker, client key custody, OS isolation and the integrity of its configured
paths are assumptions. The Windows proof scope is the tested AppContainer
identities, DACL, named pipe and fixed local file effect.

A compromised administrator, issuer or broker signing key can change the trust
inputs. The local stores and trace can share one restore authority. A coordinated
rollback within this authority can erase the information needed to distinguish
already executed from never executed. A matching signed receipt can authenticate
historical fields under its key. Inclusion, completeness and current freshness
each require their own evidence.

Physical Phase B requires distinct administration for admission, effect and
witness, plus a current-state anchor outside the tested restore authority. Key,
backup, deletion and recovery privileges are part of that boundary. An outage
or unverified lineage should preserve HOLD. Production HOLD.
