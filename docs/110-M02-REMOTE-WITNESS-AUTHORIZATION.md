# M02-R2F4I-R01 — Remote Witness per-deployment Controller ACL persistence

Status: IMPLEMENTATION / AWAITING CI. This is a fresh-schema storage foundation, not a production network service.

## Scope

Implement the durable per-deployment authorization registry required before binding mTLS peers to Remote Witness operations. Continue the operator-approved AB architecture: Raspberry Pi 4B is a separate RemoteWitness trust domain; it is not HardwareMonotonic and does not claim resistance to rollback of the Pi's entire storage trust domain.

## Data model

Schema v3 adds:

- `remote_witness_acl_state_v1`: one row per provisioned deployment. Provision creates revision 0 in the same transaction as the initial STABLE anchor. Revision 0 means never enrolled; a missing row means corruption/recovery, never auto-reinitialized.
- `remote_witness_controller_v1`: deployment ID, controller ID, SHA-256 of exact TLS leaf DER, independent Ed25519 transaction public key, permission bits, ACTIVE/REVOKED state and last ACL revision. Composite identity is unique; certificate fingerprint and signing key are unique within deployment.
- `remote_witness_acl_operation_v1`: permanent per-deployment operation IDs, contiguous ACL revision, controller ID, REGISTER/REVOKE action and digest of the canonical signed request.

No private key or certificate bytes are stored in SQLite. The global pinned metadata key signs operator authorization changes; online per-deployment transaction keys are separate. Registration rejects reuse of a Controller ID, certificate fingerprint or transaction public key. Revocation updates a tombstone and never deletes or silently reactivates the row.

## Canonical authorization request

A domain-separated fixed-width message binds action, Witness ID, deployment ID, Controller ID, certificate SHA-256, transaction public key, permission bitset, expected ACL revision and unique operation ID. Only the pinned operator authority key may sign the request. The online transaction key is rejected as the ACL authority key.

REGISTER requires a STABLE provisioned anchor. REVOKE is allowed for an existing identity even when the anchor is pending/recovery, so the operator can cut off a peer during recovery. Both operations advance the ACL revision with compare-and-swap and persist controller state plus operation history in one SQLite transaction. Duplicate operation IDs and stale revisions are rejected.

## Fail-closed checks

Open validates exact DDL, schema version, anchor-to-ACL sentinel linkage, revision continuity, operation ID/digest shape, controller state and matching last controller operation. The ACL state revision-zero sentinel cannot be recreated by Open or a second Provision. Schema v2 has no automatic migration; the prior v2 database was a disposable fixture, not production data.

## Tests

The sqliteintegration+cgo test suite adds:

- REGISTER, REVOKE and close/reopen persistence.
- Revoked tombstone retention and refusal to re-enroll same identity.
- Independent operator authority and online transaction keys.
- Invalid signature, wrong Witness ID, zero fields, unknown permissions and overflow rejection.
- Duplicate operation and stale revision rejection.
- Cross-deployment lookup denial.
- Eight concurrent requests at the same expected ACL revision: exactly one may win.
- Missing ACL sentinel and malformed operation history fail closed.

CI is required for Linux, macOS and Windows integration matrix where applicable; the actual Witness SQLite tests are selected by the existing `^TestSQLiteIdentity` selector. No CI success is claimed until the new Commit's exact run logs are inspected.

## Explicitly not complete

- Server-side TLS peer parsing and exact certificate/URI SAN binding to these records.
- Enforcement of per-deployment signing keys and permission bits inside the same Stage/Finalize SQL transaction.
- TLS listener, wire protocol, provisioning/enrollment endpoint, key protection, systemd, Pi 4B deployment or physical power-loss testing.
- Hardware monotonicity or protection against a full Pi disk-image rollback.

R01 is persistence only. R02 must bind verified TLS ConnectionState to the stored ACL and make revocation and anchor mutation linearizable in the same database transaction. Until that work and its CI pass, no network admission path may use these records.
