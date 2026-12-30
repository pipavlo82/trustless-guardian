# Phase 4 · Restore three owner files while the keeper stays at position 2

**Local rehearsal passed. Two-machine trial pending. Production HOLD.**

[Download the English kit](Guardian_Witness_Phase4_EN.zip?raw=true) · [Instructions](source/README.md) · [Source](source/) · [Operator form](source/EVIDENCE.md) · [Local test output](source/LOCAL.txt) · [Previous rehearsal](../independent-pilot/result-20261230.md)

Archive SHA-256

```
e0ca9c046d03820e0404bc536579aebb91afc2e45c91caef104fd4fa45b538c6
```

In a single Linux environment the owner saved three copies of the signed first acknowledgment, advanced to 2, then restored the three files from the snapshot. A new reader process opened the files for each decision. The owner retained its key and run context in memory. The keeper resumed twice. The two challenges differed.

| On-disk position | Signed head | Decision | Cumulative synthetic markers |
| --- | --- | --- | --- |
| 2 | 2 | MATCH_EVIDENCE_ONLY | 1 |
| 1 after restore | 2 | HOLD_ROLLBACK | 1 |

The observer was outside the restore set. A control deliberately repeated a matching probe and wrote two markers. The observer has no deduplication or execution authority. The unchanged count above measures suppression only in the tested mismatch case.

The offline review checked eight signatures and rejected eight wrong-role checks. Fourteen negative controls covered rollback, inconsistent or missing replicas, conflicting data, context, type, signature and encoding changes. Re-extraction and replay reproduced the recorded output.

The files share a filesystem. This exercise leaves host-level restore, simultaneous rollback of the keeper, independent administrative verification and real Guardian execution controls open. Use fresh disposable keys and directories. Keep all operator records private.
