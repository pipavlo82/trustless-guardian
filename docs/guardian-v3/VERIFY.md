# Reproduce the portable Guardian V3 controls

Use an isolated Python 3.12 environment with PyNaCl 1.6.2 and its dependencies
available. The workstation baseline used Python 3.12.10 and cffi 2.0.0.
From the repository root run:

```text
python -B -m unittest discover -s tests -p "test_guardian_v3*.py" -v
```

The unit fixture generates ephemeral keys and stores data in a temporary
directory. A repeated execution attempt under the same grant leaves one
synthetic SQLite effect. The legacy entry point, changed candidate bytes and
unauthenticated direct effect call each leave zero effects. The receipt test
exercises signature and named local witness verification. These commands use
portable fixtures and share no authority with a live deployment.

The committed `V03_SOURCE_MANIFEST.json` is a content inventory for the
approved candidate. Recompute it independently with any standard SHA-256
tool; the native/source-manifest helper and raw native outputs are deliberately
not part of this sanitized public preview.

The Windows AppContainer/named-pipe lane is a separately scoped research
verification. This public preview does not claim hosted CI, live OS attestation
or production deployment.

The archived Windows native lane is separately scoped. A hosted CI status for
another commit cannot certify this candidate.

Use the existing Apache-2.0 project license and third-party notices. PyNaCl
and its bundled libsodium and Python dependencies are installed separately.
Retain their distribution notices. The research source distribution carries
no third-party runtime binaries.
