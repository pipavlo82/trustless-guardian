# Guardian Witness · two-person pilot

[Download the English test kit](Guardian_Witness_Independent_Pilot_EN.zip?raw=true) · [Read the instructions](source/README.md) · [Inspect the script](source/pilot.py) · [Review the evidence form](source/EVIDENCE.md)

One person runs the owner terminal. A second person on a separately administered machine stores two synthetic checkpoints, restarts the keeper process and answers a fresh signed challenge. The owner compares that answer against current and simulated restored values. Arrange a live exchange before starting.

Use Python 3.12 and cryptography 46.0.5. Extract the four files in the ZIP to a new private folder outside the Git checkout. The archive includes SHA256SUMS for the three reviewable files above. Keep the generated keeper-private directory, database, signing key and passphrase on the keeper machine. No wallet, repository permissions or production access are needed.

**Archive SHA-256**

```text
b1a4702355de64af3facc429309087e2db270b5d252eeb6354eda6389d67977e
```

This is a rehearsal following the [Phase 3B lab](../phase3b.md). A local rehearsal verified restart, current-state agreement, and rejection of a duplicate submission, an incorrect passphrase and a modified reply. The three replica values are simulated. A successful exchange alone cannot establish administrative independence or authorize execution.
