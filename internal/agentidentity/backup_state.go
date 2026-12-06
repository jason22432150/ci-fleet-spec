package agentidentity

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
)

type identityStateRow struct {
	binding Binding
	revision, generation, sequence int64
}

// A logical snapshot of identity metadata only, not a SQLite file backup.
// Rows must be strictly ordered by Agent ID. No private key material.
type identityStateSnapshot []identityStateRow

func (s identityStateSnapshot) digest() ([32]byte, error) {
	if len(s) > maxIdentityStoreRecords { return [32]byte{}, errIdentityBackup }
	raw := binary.BigEndian.AppendUint64([]byte("cifleet-identity-state-v1\x00"), uint64(len(s)))
	keys := make(map[string]bool, len(s))
	for i, row := range s {
		b := row.binding
		if !validStoredBinding(b) || keys[b.KeyFingerprint] ||
			(i > 0 && s[i-1].binding.AgentID >= b.AgentID) ||
			row.generation < 0 || row.sequence < 0 ||
			(row.sequence > 0 && row.generation == 0) {
			return [32]byte{}, errIdentityBackup
		}
		// v1 supports enrollment followed by at most one revocation.
		if (!b.Revoked && row.revision != 1) ||
			(b.Revoked && (row.revision != 2 || row.generation == 0)) {
			return [32]byte{}, errIdentityBackup
		}
		keys[b.KeyFingerprint] = true
		for _, v := range []string{b.AgentID, b.HostID, b.KeyFingerprint} {
			raw = append(raw, byte(len(v)))
			raw = append(raw, v...)
		}
		if b.Revoked { raw = append(raw, 1) } else { raw = append(raw, 0) }
		raw = binary.BigEndian.AppendUint64(raw, uint64(row.revision))
		raw = binary.BigEndian.AppendUint64(raw, uint64(row.generation))
		raw = binary.BigEndian.AppendUint64(raw, uint64(row.sequence))
	}
	return sha256.Sum256(raw), nil
}

// All SELECTs share a single SQLite transaction. No schema initialization,
// Registry publication, checkpoint, or write is performed. Caller owns
// the pool and must independently protect its path and snapshot source.
func readIdentityState(ctx context.Context, db *sql.DB) (identityStateSnapshot, error) {
	if ctx == nil || ctx.Err() != nil || db == nil { return nil, errIdentityBackup }
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly:true})
	if err != nil { return nil, errIdentityBackup }
	defer tx.Rollback()
	var count, version int
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM agent_identity_meta_v1").Scan(&count); err != nil || count != 1 { return nil, errIdentityBackup }
	if err = tx.QueryRowContext(ctx, "SELECT schema_version FROM agent_identity_meta_v1 WHERE singleton=1").Scan(&version); err != nil || version != 1 { return nil, errIdentityBackup }
	rows, err := tx.QueryContext(ctx, "SELECT i.agent_id,i.host_id,i.key_fingerprint,i.revoked,i.revision,s.generation,s.last_sequence FROM agent_identity_v1 i LEFT JOIN agent_session_v1 s ON s.agent_id=i.agent_id ORDER BY i.agent_id COLLATE BINARY")
	if err != nil { return nil, errIdentityBackup }
	defer rows.Close()
	s := make(identityStateSnapshot, 0)
	for rows.Next() {
		var row identityStateRow
		var revoked int
		b := &row.binding
		if len(s) >= maxIdentityStoreRecords || rows.Scan(&b.AgentID,&b.HostID,&b.KeyFingerprint,&revoked,&row.revision,&row.generation,&row.sequence) != nil || (revoked != 0 && revoked != 1) {
			return nil, errIdentityBackup
		}
		b.Revoked = revoked == 1
		s = append(s, row)
	}
	if rows.Err() != nil || rows.Close() != nil { return nil, errIdentityBackup }
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM agent_session_v1").Scan(&count); err != nil || count != len(s) { return nil, errIdentityBackup }
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM agent_session_v1 s LEFT JOIN agent_identity_v1 i ON i.agent_id=s.agent_id WHERE i.agent_id IS NULL").Scan(&count); err != nil || count != 0 { return nil, errIdentityBackup }
	if _, err = s.digest(); err != nil { return nil, err }
	if err = tx.Commit(); err != nil { return nil, errIdentityBackup }
	return s, nil
}

func validateIdentityStateSuccessor(previous, next identityStateSnapshot) error {
	if _, err := previous.digest(); err != nil { return err }
	if _, err := next.digest(); err != nil { return err }
	j := 0
	for _, old := range previous {
		for j < len(next) && next[j].binding.AgentID < old.binding.AgentID { j++ }
		if j == len(next) { return errIdentityBackup }
		n := next[j]
		if n.binding.AgentID != old.binding.AgentID ||
			n.binding.HostID != old.binding.HostID ||
			n.binding.KeyFingerprint != old.binding.KeyFingerprint ||
			n.revision < old.revision || n.generation < old.generation || n.sequence < old.sequence {
			return errIdentityBackup
		}
		if old.binding.Revoked && n != old { return errIdentityBackup }
		if !old.binding.Revoked && n.binding.Revoked &&
			old.generation < maxIdentityStoreInt64 && n.generation <= old.generation { return errIdentityBackup }
		j++
	}
	return nil
}

// Bind BOTH logical snapshots to signed manifests, then compare them.
// Returns a candidate anchor only. The caller must prove the snapshots
// were obtained from the exact backup bytes, and persist the anchor safely.
func reviewIdentityStateSuccessor(anchor identityBackupAnchor, previousManifest, nextManifest identityBackupManifest, previousBytes, nextBytes []byte, previous, next identityStateSnapshot, trustedKey ed25519.PublicKey) (identityBackupAnchor, error) {
	p, err := previous.digest()
	if err != nil { return identityBackupAnchor{}, err }
	n, err := next.digest()
	if err != nil { return identityBackupAnchor{}, err }
	if err = reviewIdentityBackup(anchor, previousManifest, previousBytes, p, trustedKey); err != nil { return identityBackupAnchor{}, err }
	if err = validateIdentityStateSuccessor(previous, next); err != nil { return identityBackupAnchor{}, err }
	return reviewIdentityBackupSuccessor(anchor, nextManifest, nextBytes, n, trustedKey)
}
