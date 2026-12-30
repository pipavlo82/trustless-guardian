# Guardian Witness | Phase 3A

**Joint restore detected with an intact third store. Restore of all three stores went undetected without an external floor. Production HOLD.**

The lab asked whether a verifier can tell that two matching copies are stale. It can when a third witness retains the newer head. A fresh signature by itself only establishes what that witness signed in response to the challenge. It does not establish that the witness retained the latest state.

## Method

The host independently rechecked the [Phase 2](phase2.md) transcript and derived two blinded labels from the verified journal heads with a disposable HMAC key. It used two separate SQLite files on Windows to model the host and the phone journal. Each file was backed up at sequence 1 and advanced to 2. A separate Linux process maintained a third SQLite journal. A single operator controlled both environments.

Distinct temporary Ed25519 keys signed checkpoint inputs and witness responses under different domain prefixes. The witness rejected a premature second checkpoint and both repeat submissions. It accepted checkpoints 1 and 2 in order. After the witness reported 2, the host restored both local files to 1. The verifier checked fresh challenge responses from the witness before and after restoring its own lab database to 1.

## Observed boundary

| Host | Phone model | Third witness | Extra input | Decision |
|---|---|---|---|---|
| 2 | 2 | 2 | Saved current values | MATCH_EVIDENCE_ONLY |
| 1 | 1 | 2 | None | HOLD_BEHIND |
| 1 | 1 | 1 | None | MATCH_EVIDENCE_ONLY (missed rollback) |
| 1 | 1 | 1 | Assumed trusted head at 2 | HOLD_FLOOR |

The last row injects an assumed lower bound. The experiment did not provide a durable, independently administered source for it. The matching result in the third row was an expected negative control. It is a limitation of the design.

[All 14 outcomes](phase3a.json) matched the preselected checks, including the missed rollback. Single-copy restore, conflicting heads, missing replies, context changes and altered signatures were verifier controls using the recorded observations. The two local files and the third lab store underwent actual snapshot restores. Ten fresh synthetic replays per platform and Python mode (Windows and Linux, normal and optimized) reproduced the same outcomes, 40 local replays in total.

## Scope

No physical Pixel storage or production Guardian state was restored. No result authorized execution. This test does not establish administrative independence, hardware monotonicity, post-quantum security, receipt validity or a deployed protocol change. Phase 3B requires a trusted record of the latest accepted head whose recovery is independent of the stores under test.

This public summary omits the private transcript, lab keys, signatures, challenges and device identifiers. It reports operator observations. The portable repository CI does not replay the private lab.
