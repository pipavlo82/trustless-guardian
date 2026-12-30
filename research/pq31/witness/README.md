# Physical witness pilot | Phase 1

On 29 December 2026 a Pixel 7 running Android 16 signed nine observations over two ordered synthetic Guardian evidence bundles. A desktop driver used USB ADB. The device stored its current head in application SQLite and reported StrongBox through Android KeyInfo. The desktop verified the P-256 signatures using Python cryptography and OpenSSL. All nine verified. OpenSSL rejected all nine messages when a byte was appended to each.

[Redacted observations](phase1.json) record the operation, decision and resulting sequence. Presenting the second bundle first left the sequence at zero. Repeating the first append left it at one. A stale predecessor after the second append left it at two. Two fresh reads returned the same final head. No observation authorized execution.

## Evidence boundary

The phone witnessed digests. The host checked the underlying synthetic receipt bundles separately. The P-256 observation is separate from the PQ authorization signature and the original Guardian receipt. The initial witness public key was trusted on first use. This pilot did not independently attest that key or verify a hardware counter. It did not exercise a joint restore of host and phone, independent administration, power loss, or autonomous operation without ADB.

The lab checked that the temporary key alias was absent after deletion and that the package was absent after uninstall. These are operator observations. The public summary omits identifiers, key material, challenges, raw signatures and the private transcript. It supports review of the outcomes only. Independent cryptographic replay requires the private evidence.

Production remains on HOLD.

## Follow-up

[Phase 2](phase2.md) covers key attestation, a manual reboot and a host snapshot restore in a lab.

[Phase 3A](phase3a.md) tests joint snapshot restore with a third witness and documents the missed rollback when all three stores revert together.

[Phase 3B lab](phase3b.md) checks a signed reference against the Phase 3A fixture and documents the remaining need for independent administration.

[Independent operator pilot](independent-pilot/README.md) provides the two-person offline kit, reviewable source and evidence form for the next rehearsal.

[Two-operator rehearsal result](independent-pilot/result-20261230.md) records the verified exchange and limits of the simulated rollback check.

[Phase 4](phase4/README.md) contains the file-restore kit, local control results and instructions for a separate two-machine trial.
