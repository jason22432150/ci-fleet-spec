# M02-R2F4I-R01 — Remote Witness per-deployment Controller ACL persistence

Status: R01 persistence + R02 authenticated transition boundary implemented in source; awaiting the exact PR CI run. This is not a production network service.

## Scope

Implement the durable per-deployment authorization registry required before binding mTLS peers to Remote Witness operations. Continue the operator-approved AB architecture: Raspberry Pi 4B is a separate RemoteWitness trust domain; it is not HardwareMonotonic and does not claim resistance to rollback of the Pi's entire storage trust domain.

## Data model

Schema v4 adds:

- `remote_witness_acl_state_v1`: one row per provisioned deployment. Provision creates revision 0 in the same transaction as the initial STABLE anchor. Revision 0 means never enrolled; a missing row means corruption/recovery, never auto-reinitialized.
- `remote_witness_controller_v1`: deployment ID, controller ID, exact canonical SPIFFE-style URI SAN, SHA-256 of exact TLS leaf DER, independent Ed25519 transaction public key, permission bits, ACTIVE/REVOKED state and last ACL revision. Composite identity, URI SAN, certificate fingerprint and signing key are unique within deployment.
- `remote_witness_acl_operation_v1`: permanent per-deployment operation IDs, contiguous ACL revision, controller ID, REGISTER/REVOKE action and digest of the canonical signed request.

No private key or certificate bytes are stored in SQLite. The global pinned metadata key signs operator authorization changes; online per-deployment transaction keys are separate. Registration rejects reuse of a Controller ID, certificate fingerprint or transaction public key. Revocation updates a tombstone and never deletes or silently reactivates the row.

## Canonical authorization request

A domain-separated v2 canonical message binds action, Witness ID, deployment ID, Controller ID, exact URI SAN, certificate SHA-256, transaction public key, permission bitset, expected ACL revision and unique operation ID. Only the pinned operator authority key may sign the request. The online transaction key is rejected as the ACL authority key.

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

## R02 implementation boundary

R02 now implements server-side TLS peer extraction, exact leaf-DER SHA-256 and URI SAN binding, per-deployment transaction-key verification, permission checks, and ACL/anchor serialization inside the same SQLite write transaction. The signed readback snapshot is generated from that transaction and is returned only after commit. Offline Stage/Finalize/signed-Read helpers exist only in the SQLite integration-test build.

Still not complete:

- Production TLS listener and HTTP/wire handler that supplies the live server-side connection.
- Certificate enrollment/rotation endpoint, CA lifecycle, key protection and operator UX.
- Raspberry Pi 4B service installation, systemd hardening, backup/restore and physical power-loss tests.
- Hardware monotonicity or protection against a full Pi disk-image rollback.
- Authenticated standalone Read endpoint. The Read permission bit is persisted, but the local storage Read method is not a network API and must not be exposed without its own mTLS/ACL boundary.

Schema v4 is fresh-only. The earlier v3 schema was a disposable development fixture; no automatic v3 migration or database recreation is provided. No network admission path may be enabled until the production listener and deployment controls are implemented and verified.


## R02 — Verified mTLS principal and transaction-bound authorization

The canonical Controller URI SAN is:

spiffe://<trust-domain>/deployments/<64-lowercase-hex-deployment-id>/controllers/<64-lowercase-hex-controller-id>

The exact URI string is included in the operator-signed ACL v2 request and persisted in schema v4. The server-side peer must present exactly one URI SAN and no DNS, IP or email SANs. Its leaf certificate must be non-CA, explicitly clientAuth-only, permit digital signatures, and appear as the leaf of a TLS-verified chain. The certificate validity window is checked on every operation. Only a full TLS 1.3 handshake is accepted; resumed sessions are rejected. The TLS server must verify client certificates against its configured ClientCAs.

For each Prepare or Finalize, the Witness derives deployment/controller identity only from the server-side TLS connection, hashes the exact leaf DER, and matches URI SAN + fingerprint + ACTIVE ACL row. If the TLS leaf uses Ed25519, its public key must differ from the operator, per-deployment transaction and Witness signing keys; reuse of any of those roles is rejected. The stored per-deployment Ed25519 key verifies the transition request, manifest and Finalize proof. Prepare and Finalize permission bits are checked independently.

Authorization and anchor mutation share one SQLite transaction. Both Stage/Finalize and REGISTER/REVOKE take the ACL row's SQLite writer reservation before reading authorization state. This gives revocation and transition a serial order: an operation either commits before revocation, or observes the revoked tombstone and fails. The signed readback snapshot is read from the same transaction after the CAS and is released only after commit.

The TLS connection is an in-process server boundary only. Standalone authenticated Read, production listener, certificate enrollment service, Pi deployment and physical power-loss validation are not implemented.

## R03 revision — CI syntax repair and complete Ed25519 role separation

CI #248 (R02) exposed a truncated readWitnessRecordQuery helper in remote_witness_store.go. The parser body is restored in R03. R03 also rejects an Ed25519 TLS certificate key that is reused as the operator key, per-deployment Controller transaction key or Witness receipt key. Dedicated integration tests cover the operator-key and Witness-key reuse cases in addition to the existing Controller-key reuse case.

The R02 CI failure was a Go syntax/build failure, not a passing or skipped test result. R03 requires a new CI run against its exact commit SHA.