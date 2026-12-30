# Guardian V3.1 | PQ authorization lab

Local opt-in experiment on [PR 16](https://github.com/pipavlo82/trustless-guardian/pull/16) at `45f4000211c72947cb786f6d421aee5bbbbca156`. Production HOLD. Apache-2.0 for code. The JSON custody vectors carry their original CC0 waiver. All application changes are in this folder. Only the repository inventory was regenerated.

## Reproduce

Use Python 3.12, the preview's pinned PyNaCl 1.6.2, cffi 2.0.0 and pycparser 3.0. OpenSSL CLI must support the ML-DSA-65 and SLH-DSA-SHA2-128s profiles. Tested on Linux with OpenSSL 3.5.10. Start at the repository root. Supply a fresh output directory outside the tree.

```sh
python -B tools/publication_manifest.py --verify
python -B -m unittest discover -s tests -p 'test_guardian_v3*.py' -v
python -B -m unittest -v research.pq31.test_gate
python -B -O -m unittest -v research.pq31.test_gate
python -B -m research.pq31.mutations
python -B -m research.pq31.demo generate ../example-pq31
python -B -m research.pq31.demo replay ../example-pq31
python -P -B tools/independent_receiptos_witness_oracle.py ../example-pq31/capsule.json
```

Run both verifiers. The historical path checks the PQ companion and receipt against the supplied lab pins. The independent existing oracle checks the ReceiptOS capsule and witness. Only synthetic public fixture material is exported. Matching shipped pins demonstrate reproducibility within a fixture. Real deployment requires external trust roots, authenticated issuance and a trustworthy history service.

## Model

* Create one Gate per trusted agent, issuer and administrative domain. Inject as the verifier of the protected V3Adapter. The demo shows the wiring. Only Gate.execute supplies the scoped companion context. Other adapters remain unchanged. This is an in-process trust boundary.
* Gate.prepare belongs to the trusted issuer at issuance. It records the first mapping from authorization identity to grant and exact state digests in SQLite. A signed v03 authorization alone carries no PQ issuance epoch. Never expose prepare as a request to register arbitrary pre-existing grants. The lab requires intact storage and one writer.
* The PQ key co-signs the classical grant context. The byte preimage is defined in gate.challenge and State.digest. Domains, DER profile, issuer, exact request, action, operation and current authority are bound. OpenSSL uses the pure signatures with empty context. The state position is a trusted total order. A change of position or clock tick requires a fresh grant in this deliberately strict experiment.
* At dispatch the original grant, IPC peer, authorization policy and signature must all pass. The final clock check is before reservation. State updates are serialized with execution only inside this instance. Rotation and app-key or delegation changes invalidate outstanding pins. Owner return after escrow needs a binding at or after reacquisition. Unknown history or finality holds the action. No arbitrary user supplied historical time can authorize execution.
* The first commit gets a detached Ed25519 observation linking the original signed receipt, PQ companion and state. Historical replay checks action-time authority under the saved state and re-computes the result from actual effect bytes. Observation and receipt are distinct. Neither grants execution. A later rotation does not erase past evidence. Loss of history makes the claim unverifiable. Incident-driven retrospective invalidation is outside this profile.
* The 1,024-case table in reference.py imports no application code. It is a separate expectation model by the same author. It is not an independent external audit or an execution of the full ODTG project. Mutation tests edit disposable copies. The custody reader consumes supplied validity flags. The local signing tests use real keys separately.

## Limits

No live registry, chain-finality proof, EVM execution, production wall clock, independently administered witness, HSM, coordinated rollback protection, multi-process linearization or PQ recovery is claimed. The local observation is written after the effect. A crash in that interval may leave no PQ observation. A cached receipt cannot mint a new one. Recovery in the unchanged preview is tested separately. Production requires durable authenticated recovery across that gap, freshness from an independent domain, externally trusted pins and verified history through the actual effect. Local hybrid admission does not make Ed25519 receipts, witnesses or the full stack post-quantum. No FIPS validation or full ERC conformance is claimed.

## Specification boundaries

* [ERC-8373](https://github.com/ethereum/ERCs/blob/cbaa163da779afd76bd68817116fa612dc548b62/ERCS/erc-8373.md) and [custody fixtures](https://github.com/ethereum/ERCs/blob/cbaa163da779afd76bd68817116fa612dc548b62/assets/erc-8373/pq-key-binding-v1.custody-vectors.json). Fixture SHA-256 `9260f2b7482156cbdbeacc9d3f0446bf3ff7441581c92a46b60a6082ce51462f`. Artifact admission and the illustrative ownership flag are separate. The additional execution conditions are Guardian lab policy.
* [ERC-8107](https://github.com/ethereum/ERCs/blob/cbaa163da779afd76bd68817116fa612dc548b62/ERCS/erc-8107.md) and [ERC-8448](https://github.com/ethereum/ERCs/blob/cbaa163da779afd76bd68817116fa612dc548b62/ERCS/erc-8448.md) supply distinct validation profiles. The delegated EOA example takes precomputed outcomes at validation. It does not re-evaluate an accepted amendment at execution. [EIP-8586](https://eips.ethereum.org/EIPS/eip-8586) motivates the simulated application key change.
* [ERC-8404](https://github.com/ethereum/ERCs/blob/cbaa163da779afd76bd68817116fa612dc548b62/ERCS/erc-8404.md) motivates recomputation. This patch reuses the existing local RVR and VECA profiles without changing their format.
* [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) and [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) are the signature references. Key establishment is outside this experiment.

## Local continuation | authenticated evidence recovery

The optional JournalGate in recovery.py extends Gate. Use the same issuer, observer, authenticated client and persistent stores after restart. Supply an operator-controlled history keyed by State.digest(). The original Gate remains available for baseline comparisons.

A signed intent records the exact companion and pinned state before reservation. Recovery authenticates the v03 recovery transcript and checks the stored intent, issuance pin, historical grant, PQ signature, actor and authority at the original snapshot. Only the existing v03 reconciliation path may read the retained effect, witness and receipt. This path has no mandate to reserve or dispatch. A committed receipt with intact prior evidence can complete an interrupted observation. An already stored observation must verify and is returned unchanged. An interrupted attempt with no retained effect, a missing precommit or missing history remains on HOLD. An invalid client is rejected.

Run from the repository root with `python -B -m unittest -v research.pq31.test_recovery`. The tests deliberately stop disposable child processes at selected boundaries. They use synthetic keys in memory and transient SQLite files. Evidence recovery after an ownership change assumes the recovery client is independently authorized to read the old evidence. The historical grant does not authorize a new action.

Limits of this follow-up include local single-writer storage, a trusted snapshot source and an available original observer key. The signed intent is preparatory evidence. It does not prove an effect occurred. Missing or rolled-back entire databases, loss of the observer key, independent administration, hardware freshness, cross-process ordering, live chain finality and atomicity across services remain outside the evidence. The tests exercise Python v03 functions on Linux. They do not run native Windows IPC or test physical power loss. Production HOLD.
