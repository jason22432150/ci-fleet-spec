package agentidentity

import (
	"context"
	"crypto/ed25519"
)

// Test-only coordination contract. The anchor backend MUST live outside
// the database rollback domain and provide durable linearizable CAS.
// Neither that backend nor a production database writer is implemented.
type identityAnchorRecord struct {
	current identityBackupAnchor
	pending identityBackupAnchor
}

func (r identityAnchorRecord) stable() bool {
	return r.current.valid() && r.pending == (identityBackupAnchor{})
}

type identityAnchorBackend interface {
	read(context.Context) (identityAnchorRecord, error)
	compareAndSwap(context.Context, identityAnchorRecord, identityAnchorRecord) error
}

type identityBackupFixtureData struct {
	manifest identityBackupManifest
	bytes []byte
	state identityStateSnapshot
}

// Implementations must be exclusive fixture owners. commit must compare
// the exact predecessor, durably write the successor, and never retry an
// ambiguous result. read must return independently observed immutable data.
type identityBackupFixtureStore interface {
	read(context.Context) (identityBackupFixtureData, error)
	commit(context.Context, identityBackupFixtureData, identityBackupFixtureData) error
}

func reviewStableIdentityRecord(r identityAnchorRecord, d identityBackupFixtureData, key ed25519.PublicKey) error {
	if !r.stable() { return errIdentityBackup }
	digest, err := d.state.digest()
	if err != nil { return errIdentityBackup }
	return reviewIdentityBackup(r.current, d.manifest, d.bytes, digest, key)
}

// Read-only review, never a listener/admission permit. A pending intent
// always requires operator review, even if the database matches either side.
func inspectIdentityAnchor(ctx context.Context, a identityAnchorBackend, db identityBackupFixtureStore, key ed25519.PublicKey) error {
	if ctx == nil || ctx.Err() != nil || a == nil || db == nil { return errIdentityBackup }
	r, err := a.read(ctx)
	if err != nil || !r.stable() { return errIdentityBackup }
	d, err := db.read(ctx)
	if err != nil || reviewStableIdentityRecord(r, d, key) != nil { return errIdentityBackup }
	again, err := a.read(ctx)
	if err != nil || again != r || ctx.Err() != nil { return errIdentityBackup }
	return nil
}

// Stage an external pending intent BEFORE changing database state, then
// verify the acknowledged successor before publishing the stable anchor.
// All failures stop; never clear pending, retry, restore or re-anchor here.
// Success only means fixture consistency, not authorization.
func advanceIdentityAnchor(ctx context.Context, a identityAnchorBackend, db identityBackupFixtureStore, next identityBackupFixtureData, key ed25519.PublicKey) error {
	if ctx == nil || ctx.Err() != nil || a == nil || db == nil { return errIdentityBackup }
	old, err := a.read(ctx)
	if err != nil || !old.stable() { return errIdentityBackup }
	prev, err := db.read(ctx)
	if err != nil { return errIdentityBackup }
	candidate, err := reviewIdentityStateSuccessor(old.current, prev.manifest, next.manifest, prev.bytes, next.bytes, prev.state, next.state, key)
	if err != nil || ctx.Err() != nil { return errIdentityBackup }
	pending := identityAnchorRecord{current: old.current, pending: candidate}
	stable := identityAnchorRecord{current: candidate}
	if a.compareAndSwap(ctx, old, pending) != nil { return errIdentityBackup }
	// Confirm the intent independently before writing. If uncertain, stop.
	observed, err := a.read(ctx)
	if err != nil || observed != pending || ctx.Err() != nil { return errIdentityBackup }
	if db.commit(ctx, prev, next) != nil { return errIdentityBackup }
	actual, err := db.read(ctx)
	if err != nil || reviewStableIdentityRecord(stable, actual, key) != nil || ctx.Err() != nil { return errIdentityBackup }
	if a.compareAndSwap(ctx, pending, stable) != nil { return errIdentityBackup }
	observed, err = a.read(ctx)
	if err != nil || observed != stable || ctx.Err() != nil { return errIdentityBackup }
	return nil
}
