# Guardian Witness | Phase 2

**VERIFIED_SCOPED · Production HOLD.** A Pixel 7 on Android 16 retained the same signing key and journal head across one manual reboot. The host observed a boot count increase of one over ADB. The first signed read after restart matched the last pre-restart append. Retrying the original request and presenting a stale predecessor both left the journal unchanged. The correct successor advanced it exactly once in this run.

## Key and observations

The desktop checked the five-certificate chain against a pinned Google root, revocation status, enrollment challenge, leaf key, application identity and APK signing certificate. The accepted enrollment reported StrongBox for the key and attestation, KeyMint 300 and a locked device with verified boot at key creation. After restart the host rechecked the original chain with refreshed status data and verified a fresh signed response. This does not attest the new boot.

An earlier attempt stopped before appending because the host misclassified vendor and boot patch dates (tags 718 and 719). The corrected profile checks the date format. The host suite passed 38 checks in both normal and optimized Python. The lab removed the first key and package and started a separate session with a fresh key.

A separate desktop script verified all seven P-256 signatures and both commitments to synthetic Guardian evidence bundles. It rejected all seven altered messages. The witness signed observations with execution authority set to NONE. These signatures grant no permission to act and do not replace Guardian authorization or receipt verification.

## Restore experiment

The host restored a separate SQLite snapshot at sequence 1 and compared it with the verified phone head at 2. It also tested a conflicting digest at equal height, simulated an unavailable witness and compared matching heads. [Redacted results](phase2.json) list the four decisions and the ordered observations. The live Guardian registry and phone journal were never rolled back.

## Scope and cleanup

The operator matched the deleted key fingerprint to the enrolled key, checked alias absence twice and checked package and instrumentation absence after uninstall. The public record omits identifiers, certificates, challenges, signatures, key material and the private transcript. It cannot independently reproduce the cryptographic checks. No hardware monotonic counter, joint rollback resistance or independent administration was established.
