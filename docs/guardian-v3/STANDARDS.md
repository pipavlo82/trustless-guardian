# Optional adapters

Keep signed admission, persistent single-use state and protected effects inside
Guardian. Optional versioned adapters consume public, pinned standards and export
typed evidence for separate policy evaluation.

- ERC-8404/RVR and ReceiptOS support recomputation and evidence inspection.
  VECA can interpret verification claims at a separate policy boundary.
- ERC-8004 can resolve chain-scoped identity facts. An optional ERC-8354
  conjunct can narrow admission under a pinned local policy.
- ERC-8373, ERC-8547 and ERC-8553 require separate lifecycle, historical
  attribution, freshness and recovery checks.
- EIP-8051, EIP-8355 and EIP-7932 are interoperability study inputs. An
  adapter needs an explicit deployment profile, encoding and scheme ID.
- NIST FIPS 203 defines ML-KEM key establishment. FIPS 204 and FIPS 205
  define ML-DSA and SLH-DSA signatures. Signature verification supplies a
  cryptographic observation to policy.

Each adapter needs positive, negative and unavailable-evidence controls pinned
to its specification revision. See the [Ethereum standards index](https://eips.ethereum.org/)
and [NIST PQC project](https://csrc.nist.gov/projects/post-quantum-cryptography).
