# Guardian Witness | Phase 3B lab

**A retained reference exposed the three-copy rollback in the fixture. Administrative independence remains unverified. Production HOLD.**

[Phase 3A](phase3a.md) supplied a lower bound directly to the verifier. This run used a separate Linux process to check the two signed checkpoints, their predecessor link and three witness responses from the frozen Phase 3A lab. The process selected the last checkpoint of that fixed chain, sequence 2. It did not track new commits.

## Two recorded exchanges

Windows issued two distinct challenges. The Linux process used a temporary Ed25519 key to sign the sequence and digest together with the challenge, epoch, actor, witness, reference key and authority NONE. The verifier checked the response against its configured key and the outstanding challenge. Both environments had the same operator.

| Values compared on Windows | Signed reference | Decision |
|---|---|---|
| Three copies at 2 | 2 | MATCH_EVIDENCE_ONLY |
| Three restored values at 1 | 2 | HOLD_ROLLBACK |

These exchanges used values from the earlier lab. The Windows replay also read both restored SQLite files and compared them to the recorded values. No physical Pixel storage or production registry was restored in this phase.

## Controls and limits

[All 22 recorded outcomes](phase3b.json) reproduced under normal and optimized Python on Linux and Windows. They comprise the two exchanges and 20 local controls. A missing response, a conflicting digest, a reused response and a signature under a former key after manual replacement of the trusted key each failed closed. Manual replacement did not test authorization of rotation or historical key validity.

**One expected control missed a rollback.** When the reference was also modeled as stale at 1, all four values agreed and returned MATCH_EVIDENCE_ONLY. A fresh signature over a stale reference cannot establish the latest committed state. Matching evidence grants no authority to execute.

An independent trial still needs a separately controlled record that receives new checkpoints before restore, retains its latest accepted head across restart and can be checked against a separately authenticated public key. Recovery rights over that record and key must be documented. A second process or a different machine alone does not demonstrate that separation.

This public report contains no private transcript, keys, signatures, challenge values or device identifiers. Repository CI runs the portable suite. Independent replay of the recorded exchanges requires the private lab materials.
