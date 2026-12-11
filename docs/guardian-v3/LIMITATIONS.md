# Guardian V3 known limitations

- The named-pipe v03 recovery lane reconciles retained local evidence in the
  tested Windows configuration. Unavailable or ambiguous evidence yields HOLD.
- The scoped independent receipt oracle verifies v2 bindings against a local
  single-entry witness and retained effect and consumption records.
- Portable SQLite effects and Windows protected file effects have different
  transactional scope. Arbitrary external effects require effect-native
  idempotency and an independently observable outcome.
- Current-head freshness and independent administrative control require
  Phase B. A local witness or a hardware capability inventory offers only
  its own scoped evidence.
- Coordinated rollback of every tested local state source is a known
  counterexample. Exactly-once effect and completion are open.
- Historical v02 entry points refuse protected execution in the candidate.
  Hosted v03 CI needs first execution on an authorized public ref. Production HOLD.
