# Trustless Guardian — Guardian V3 sanitized research preview

Guardian V3 studies a bounded boundary for AI-agent actions:

`authenticated admission -> constrained execution -> observed effect -> independent recomputation`

This branch is a sanitized research preview pinned to approved candidate
`8fbd6139aac27983861398b3ea74919d96a413b0`. It is not a production release,
hosted service, certification or guarantee of arbitrary external execution.

## Scoped properties

In the configured v03 Windows research path, the reviewed evidence supports:

- signed grant binding to request, action and resource;
- single-use authorization keyed by authenticated issuer namespace plus grant ID,
  independently of `execution_id`;
- authenticated recovery over the named-pipe/AppContainer path for an existing
  operation;
- refusal of the reviewed legacy/direct bypasses;
- current receipt relations in the tested local witness scope; and
- fail-closed `UNKNOWN/HOLD` when required effect evidence is absent or
  unverifiable.

## Portable quickstart

Use an isolated Python 3.12 environment with PyNaCl 1.6.2 and its dependencies:

```powershell
python -m pip install PyNaCl==1.6.2 cffi==2.0.0 pycparser==3.0
python -B tools/publication_manifest.py --verify
python -B -m unittest discover -s tests -p "test_guardian_v3*.py" -v
```

The fixtures generate ephemeral keys and use disposable local stores. They do
not contact a live deployment or use production credentials.

## Verification boundary

`tools/v03_receipt_oracle.py` is a separate verifier that uses only standard
Python libraries plus PyNaCl; it does not import Guardian implementation code.
`PUBLICATION_MANIFEST.json` covers this public tree only. The historical
43-member private research manifest is preserved as a reference and is not
claimed to describe this sanitized tree.

## Explicit non-claims

This preview does not establish arbitrary external-effect exactly-once,
distributed atomicity, coordinated rollback resistance, independent latest-head
freshness or TPM hardware monotonicity. Phase B is
`BLOCKED_MISSING_INDEPENDENT_DOMAIN`. Production remains `HOLD`.

Guardian V3, Sidecar and any future Receipt Gate or BASTYN adapters remain
separate technologies and trust domains unless a later, explicit interface
agreement says otherwise.

Licensed under Apache-2.0; third-party notices remain in
`THIRD_PARTY_NOTICES.md`.
