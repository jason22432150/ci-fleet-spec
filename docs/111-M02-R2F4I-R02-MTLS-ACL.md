# M02-R2F4I-R02 — Verified mTLS principal and transaction-bound RemoteWitness ACL

Status: R03 SOURCE REPAIR COMMITTED / AWAITING EXACT CI. R02 CI #248 failed Go compilation because readWitnessRecordQuery was truncated; R03 restores it and extends key-role separation. No production network listener or Pi deployment is claimed.

## Objective

Close the R01 gap: a persisted Controller ACL is not authorization until the Witness derives the peer identity from a verified server-side TLS connection and enforces the per-deployment key and permissions in the same transaction as the anchor transition.

## Canonical Controller identity

The exact URI SAN format is:

spiffe://<trust-domain>/deployments/<64-lowercase-hex-deployment-id>/controllers/<64-lowercase-hex-controller-id>

The trust domain is a lowercase ASCII DNS name. Query strings, fragments, user-info, ports, percent-encoded/noncanonical paths, uppercase hex, zero IDs and alternate URI forms are rejected.

The operator-signed ACL v2 request binds:
- Witness ID and deployment ID
- Controller ID and exact URI SAN string
- SHA-256 of the exact TLS leaf DER
- Independent per-deployment Ed25519 transaction public key
- Permission bitset, expected ACL revision and unique operation ID

Schema v4 persists the exact URI SAN. The previous schema v3 was a disposable fixture; there is no automatic migration or database recreation.

## TLS peer validation

The transition boundary accepts a server-side tls.Conn, not a caller-supplied ConnectionState or identity fields in the request. It requires:
- Completed TLS 1.3 handshake
- No session resumption
- At least one peer certificate and verified chain
- Peer leaf equals the leaf at the head of a verified chain
- Leaf is not a CA and has valid basic constraints
- Explicit clientAuth-only EKU
- Digital-signature key usage
- Current NotBefore/NotAfter validity at each operation
- Exactly one URI SAN, with no DNS, IP or email SANs
- Canonical URI SAN that binds the deployment and Controller IDs

The certificate fingerprint is computed from PeerCertificates[0].Raw (exact DER), never from request payload, SPKI alone, or a client-provided hash. If the TLS leaf uses Ed25519, its public key must differ from the operator, Controller transaction and Witness signing keys. The production TLS listener must use a client-certificate-verifying configuration and supply its live server-side connection to this boundary.

## Authorization and transaction ordering

For every Prepare or Finalize:
1. Derive deployment ID, Controller ID, URI SAN and leaf DER fingerprint from the server-side TLS connection.
2. Begin a SQLite write transaction.
3. As the first SQL operation, update the deployment ACL revision to itself. This no-op write obtains SQLite's writer reservation and serializes against REGISTER/REVOKE.
4. Load the exact matching ACTIVE ACL row and verify certificate fingerprint, URI SAN, per-deployment signing key and requested permission bit.
5. Verify the transition request with the stored per-deployment key.
6. Verify the manifest or Finalize assertion with that same key.
7. Apply the anchor CAS and permanent operation record inside the same transaction.
8. Read the resulting anchor and operation ID from that transaction, sign the readback receipt, and commit.
9. Return the receipt only after successful commit.

REGISTER/REVOKE take the same ACL-row writer reservation before reading or updating ACL state. Therefore:
- If Stage/Finalize obtains the reservation first, that operation commits before a subsequent revocation.
- If REVOKE obtains it first, the later operation sees the tombstone and fails.
- A revoked peer cannot use an already-established TLS connection for a later transition.

The readback receipt is generated from the same transaction snapshot as the anchor CAS. This avoids a second operation racing between commit and a post-commit readback. If commit status is ambiguous or the response is lost, the caller must perform a fresh Read; it must not automatically replay the transition.

## Key separation

- Pinned global operator key: signs only ACL REGISTER/REVOKE requests.
- Per-deployment Controller key: signs transition request, backup manifest and Finalize assertion.
- Witness key: signs readback and transition receipts.
- TLS client certificate key: authenticates the mTLS peer and must be distinct from the online transaction key.

No private key or certificate bytes are stored in SQLite. ACL schema validation checks URI canonicality and exact row linkage on open.

## Tests added

- Real TLS 1.3 mutual-authentication handshake over net.Pipe; client-side TLS connection is rejected as a server peer.
- Successful authenticated Prepare and Finalize with independent operator, Controller, Witness and TLS certificate keys.
- Revocation takes effect on an already-established TLS connection.
- A different transaction key is rejected even when the TLS certificate is valid.
- Reusing the TLS Ed25519 certificate key as the operator, transaction signing or Witness signing key is rejected.
- A Controller with Prepare but without Finalize permission cannot Finalize.
- Same URI SAN with a different leaf certificate is rejected by DER fingerprint.
- Different URI SAN / Controller ID is rejected.
- Concurrent Stage and REVOKE serialize; if Stage wins, it is before REVOKE, otherwise it is denied.

## Explicit non-goals / remaining work

- No production HTTP/TCP listener or wire handler.
- No authenticated standalone Read API; the Read permission bit is persisted but not yet enforced by a network endpoint.
- No certificate enrollment, CA rotation, key storage/rotation UI or operator approval flow.
- No systemd service, Pi 4B installation, backup/restore or physical power-loss tests.
- No TPM/NV Extend or HardwareMonotonic claim.
- No protection against full rollback of the Pi's own disk image; this is outside the approved RemoteWitness trust boundary.
- No schema v3 migration.

## CI gate

The R02 commit must be validated by a new PR CI run whose head SHA exactly matches the commit. The existing RustSec finding RUSTSEC-2026-0543 for the lock-only chrono 0.4.45 advisory remains a separate strict security gate; this implementation does not suppress or waive it.


## R03 correction record

R02 CI #248 failed on all three Go platform jobs at compile time. The exact error was a truncated copy(pending.commitment[:], pc expression in remote_witness_store.go, followed by an unexpected token. R03 restores the complete readWitnessRecordQuery implementation, including the pending operation ID and return path.

R03 also completes Ed25519 role separation: a TLS leaf key cannot equal the global operator key, per-deployment transaction key or Witness receipt key. Integration tests explicitly exercise operator-key and Witness-key reuse.