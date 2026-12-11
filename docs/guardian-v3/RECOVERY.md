# v03 authenticated recovery

The established execution exchange keeps its original two frames. Recovery starts
with a versioned hello on the same Windows AppContainer pipe and requires a
fresh server challenge. The peer signs its identity, the challenge and SHA-256 of
the exact recovery envelope. The broker binds it to the observed Windows actor
and the configured issuer, resource, action and signed grant. Trusted keys are
independent inputs. A stale challenge or changed request is refused.

Recovery operates on an existing registry row. Attempt IDs do not alter the
identity of the consumed authorization. Concurrent recovery may reconcile a
retained commit and return its receipt. Missing, conflicting or ambiguous
observations yield HOLD without dispatching an effect. A pending filesystem
operation with matching endpoint bytes lacks sufficient commit evidence.

Receipt v2 adds explicit issuer, resource, consumption and recovery commitments.
The verifier requires the grant, retained registry row, durable effect bytes and
result, and independently verified witness entry. Older receipt bytes remain
historical. The scoped independent oracle supports one retained witness entry.
The live broker checks the named row and its immediate predecessor. Freshness is
marked LOCAL_NOT_INDEPENDENT. Physical Phase B and production remain HOLD.

Run the source manifest check, portable suite and native fixture in the v03 CI
workflow. Historical artifact manifests and CI results retain their original scope.
