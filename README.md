# Trustless Guardian V3.1

Can a client recover the receipt for a completed operation without starting
the worker again? This research preview makes that question reproducible on
a local machine. A synthetic request goes through Guardian, a disposable
Python worker produces a file, and the client requests the receipt again.

The joined test checks that the original and recovered receipts match, that
the worker ran once and that the effect store contains one effect. It also
checks a separate observation of that same operation, then recomputes the
effect and result digests. No service account, wallet or network access is
needed for the tests.

## Run the preview

Use Python 3.12 in a virtual environment **outside this directory**. Install
the dependencies, then run these commands from a clean checkout or the root
of the extracted ZIP.

```sh
python -m pip install PyNaCl==1.6.2 cffi==2.0.0 pycparser==3.0
python -B tools/publication_manifest.py --verify
python -B -m unittest discover -s tests -p "test_guardian_v3*.py" -v
python -B -O -m unittest discover -s tests -p "test_guardian_v3*.py" -v
```

Expect a verified inventory and **34 tests** in each mode. See
[Verification](docs/guardian-v3/VERIFY.md) for the control groups and limits.
The [joined scenario](tests/test_guardian_v31_join.py) includes six checks
for altered evidence. They are subtests of one operation.

## Reading the result

| Stage | Observation |
| --- | --- |
| Admission | Guardian checks the signed grant and request binding. |
| Recovery | A v1 checkpoint and authenticated recovery request return the original receipt. Missing or mismatched evidence stops recovery in the tested cases. |
| Export | A separate v2 witness signs a commitment. The ReceiptOS packet carries the original signature and effect data. |
| Verification | A separate Python process checks signatures and selected cross-record fields. Local RVR and VECA helpers recompute the result and report a scoped evaluation. |

The version label identifies this combination of tests and modules. It
does not change the v03 receipt format. The [V3 preview](https://github.com/pipavlo82/trustless-guardian/pull/15)
provides the original 16 Guardian modules and 20 portable tests.

## Scope

Use only the generated fixtures. The worker runs with the local user's
permissions. Its signed dispatch and the two witness keys are part of a
local model. They do not provide host isolation or independent administration.
The capsule contains its verification keys. Verification establishes
internal consistency under those supplied keys. It cannot establish who
controls them or whether the observed head is the latest one.

A successful run applies to this local workflow. It provides no general
exactly-once guarantee for external effects. Production remains on hold.
[Limitations](docs/guardian-v3/LIMITATIONS.md) describe the original core.
[License](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES.md)
