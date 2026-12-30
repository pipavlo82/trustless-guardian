# Guardian Witness · independent operator rehearsal

This is a new synthetic exercise for two people. It contains no original Phase 3B transcript. It does not change Guardian, authorize actions or require a network service. It is separate from the [published Phase 3B report](https://github.com/pipavlo82/trustless-guardian/blob/a7aca6d2de180e197dee2fc2f2a2687db93ffac3/research/pq31/witness/phase3b.md).

## Roles

The owner runs the verifier on one machine. The keeper uses a separate machine under their own administration. The owner must have no direct or delegated ability to recover the keeper account, restore its backups, change its software or substitute the keeper's trusted key. Check shared administrators, remote support, managed accounts and account recovery before claiming separation. Record any uncertainty. If either person can independently rewrite both sides, label the run a rehearsal only.

No access to the other person's device, repository, cloud account, wallet or credentials is needed. Exchange only public test keys and synthetic signed lines over an authenticated channel. Confirm the full public keys by a second trusted method before proceeding. Never send passphrases, private directories, private keys or original device data. Do not use production credentials.

## Setup

Each participant inspects pilot.py and verifies its SHA-256 against SHA256SUMS. Compare the archive digest separately. Use Python 3.12 with cryptography 46.0.5, the versions tested on Linux. For example, on a lab machine with a suitable virtual environment you can run

```sh
python -m pip install cryptography==46.0.5
```

Use a real interactive terminal in a new private directory on each machine, outside synced folders and shared backups. The script does not connect to the network. Each line starting with a square bracket is a complete signed message. Copy it as a single line with no extra spaces. Never paste a message at a shell prompt. Wait for the running Python program.

## Run

1. Owner runs `python -B pilot.py owner`. Send the public key to the keeper. Keep this terminal open for the entire test.
2. Keeper runs `python -B pilot.py new`. Confirm and enter the owner's public key. Create a long random disposable local passphrase and retain it for the restart. Send only the displayed keeper public key to the owner. The keeper-private folder stays on the keeper's machine.
3. Owner checks the public key and enters it. Relay the resulting signed line to the keeper. Keeper pastes it and sends the returned line to the owner. Owner pastes that reply. Repeat once for the second checkpoint. Confirm that the owner saw both verified acknowledgments and the keeper process exited. Record both acknowledgments before testing restoration.
4. Keeper runs `python -B pilot.py resume` in the same directory. Unlock the temporary test key locally. Check for the same public key and two stored rows. Independently confirm both to the owner. Do not re-enroll a changed key.
5. Owner presses Enter to issue a fresh signed challenge. Relay the line to the keeper and the reply back to the owner. The response must confirm position 2 under the original key. Expect MATCH_EVIDENCE_ONLY for the current simulation and HOLD_ROLLBACK for the restored simulation. No decision grants execution authority.
6. On any error, missing reply or changed key, record HOLD. If there is no reply within the agreed window, stop manually with Ctrl+C. There is no automatic timeout. A replacement run needs a new folder and fresh keys on both sides.
7. Complete the evidence form separately. After review, dispose of the temporary local test folder under the keeper's own policy. Never package that folder with results.

## Interpretation

The test uses Ed25519 and a local SQLite journal. An encrypted disposable signing key remains on the keeper machine for a process restart. This is a research aid. The keeper is trusted to protect it. The test checks receipt of two ordered new records and continuity across a process restart. It models the three replica values in memory. It cannot establish physical rollback resistance, key rotation, administrative independence or production readiness by itself. A subsequent physical trial must use isolated disposable copies and independently recorded before-and-after evidence.
