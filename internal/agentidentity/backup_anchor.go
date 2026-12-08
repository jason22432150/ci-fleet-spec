package agentidentity

import (
	"context"
	"crypto/ed25519"
)

// The backend must be outside the Controller SQLite rollback domain.
// stage verifies and durably records a signed successor as pending;
// finalize can only publish that exact pending successor.
type identityAnchorBackend interface {
	read(context.Context) (identityAnchorRecord, error)
	stage(context.Context, identityAnchorRecord, identityAnchorRecord, identityBackupManifest) error
	finalize(context.Context, identityAnchorRecord, identityAnchorRecord) error
}

type identityAnchorRecord struct {
	current identityBackupAnchor
	pending identityBackupAnchor
}

func (r identityAnchorRecord) stable() bool {
	return r.current.valid() && r.pending == (identityBackupAnchor{})
}

type identityBackupFixtureData struct {
	manifest identityBackupManifest
	bytes []byte
	state identityStateSnapshot
}

type identityBackupFixtureStore interface {
	read(context.Context) (identityBackupFixtureData, error)
	commit(context.Context, identityBackupFixtureData, identityBackupFixtureData) error
}

func validAnchorStageTransition(old, next identityAnchorRecord, manifest identityBackupManifest) bool {
	if !old.stable() || next.current != old.current || !next.pending.valid() ||
		next.pending.deployment != old.current.deployment ||
		old.current.revision == ^uint64(0) ||
		next.pending.revision != old.current.revision+1 ||
		manifest.deployment != old.current.deployment ||
		manifest.revision != next.pending.revision ||
		manifest.previous != old.current.commitment {
		return false
	}
	commitment, err := manifest.commitment()
	return err == nil && commitment == next.pending.commitment
}

func validAnchorFinalizeTransition(pending, stable identityAnchorRecord) bool {
	return pending.current.valid() && pending.pending.valid() &&
		pending.pending.deployment == pending.current.deployment &&
		pending.current.revision < ^uint64(0) &&
		pending.pending.revision == pending.current.revision+1 &&
		stable.current == pending.pending &&
		stable.pending == (identityBackupAnchor{})
}

func reviewStableIdentityRecord(r identityAnchorRecord, d identityBackupFixtureData, key ed25519.PublicKey) error {
	if !r.stable() {
		return errIdentityBackup
	}
	digest, err := d.state.digest()
	if err != nil {
		return errIdentityBackup
	}
	return reviewIdentityBackup(r.current, d.manifest, d.bytes, digest, key)
}

// Read-only review, never a listener/admission permit. A pending intent
// always requires operator review, even if the database matches either side.
func inspectIdentityAnchor(ctx context.Context, a identityAnchorBackend, db identityBackupFixtureStore, key ed25519.PublicKey) error {
	if ctx == nil || ctx.Err() != nil || a == nil || db == nil {
		return errIdentityBackup
	}
	r, err := a.read(ctx)
	if err != nil || !r.stable() {
		return errIdentityBackup
	}
	d, err := db.read(ctx)
	if err != nil || reviewStableIdentityRecord(r, d, key) != nil {
		return errIdentityBackup
	}
	again, err := a.read(ctx)
	if err != nil || again != r || ctx.Err() != nil {
		return errIdentityBackup
	}
	return nil
}

// Stage the signed successor at the independent anchor BEFORE changing
// database state. Then verify the DB readback and finalize the same intent.
// All errors, including ambiguous acknowledgements, stop the operation.
func advanceIdentityAnchor(ctx context.Context, a identityAnchorBackend, db identityBackupFixtureStore, next identityBackupFixtureData, key ed25519.PublicKey) error {
	if ctx == nil || ctx.Err() != nil || a == nil || db == nil {
		return errIdentityBackup
	}
	old, err := a.read(ctx)
	if err != nil || !old.stable() {
		return errIdentityBackup
	}
	prev, err := db.read(ctx)
	if err != nil {
		return errIdentityBackup
	}
	candidate, err := reviewIdentityStateSuccessor(old.current, prev.manifest, next.manifest, prev.bytes, next.bytes, prev.state, next.state, key)
	if err != nil || ctx.Err() != nil {
		return errIdentityBackup
	}
	pending := identityAnchorRecord{current: old.current, pending: candidate}
	stable := identityAnchorRecord{current: candidate}
	if !validAnchorStageTransition(old, pending, next.manifest) ||
		a.stage(ctx, old, pending, next.manifest) != nil {
		return errIdentityBackup
	}
	observed, err := a.read(ctx)
	if err != nil || observed != pending || ctx.Err() != nil {
		return errIdentityBackup
	}
	if db.commit(ctx, prev, next) != nil {
		return errIdentityBackup
	}
	actual, err := db.read(ctx)
	if err != nil || reviewStableIdentityRecord(stable, actual, key) != nil || ctx.Err() != nil {
		return errIdentityBackup
	}
	if a.finalize(ctx, pending, stable) != nil {
		return errIdentityBackup
	}
	observed, err = a.read(ctx)
	if err != nil || observed != stable || ctx.Err() != nil {
		return errIdentityBackup
	}
	return nil
}
