//go:build sqliteintegration && cgo

package agentidentity

import (
	"bytes"
	"context"
	"crypto/ed25519"
)

// These methods deliberately exist only in the SQLite integration-test build.
// They exercise storage primitives with fixture keys and must never be included
// in a production Witness binary.

func (s *SQLiteRemoteWitnessStore) signedReadFixture(ctx context.Context, deployment, challenge [32]byte, key ed25519.PrivateKey) (witnessReadReceipt, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || challenge == ([32]byte{}) || len(key) != ed25519.PrivateKeySize {
		return witnessReadReceipt{}, ErrWitnessStore
	}
	pub := key.Public().(ed25519.PublicKey)
	if bytes.Equal(pub, s.controllerKey) || bytes.Equal(pub, make([]byte, ed25519.PublicKeySize)) {
		return witnessReadReceipt{}, ErrWitnessStore
	}
	record, operation, err := s.readWitnessRecord(ctx, deployment)
	if err != nil {
		return witnessReadReceipt{}, err
	}
	receipt := witnessReadReceipt{witnessID: s.witnessID, challenge: challenge, record: record, operationID: operation}
	raw, err := witnessReadReceiptMessage(receipt)
	if err != nil {
		return witnessReadReceipt{}, err
	}
	copy(receipt.signature[:], ed25519.Sign(key, raw))
	if ctx.Err() != nil || !ed25519.Verify(pub, raw, receipt.signature[:]) {
		return witnessReadReceipt{}, ErrWitnessStore
	}
	return receipt, nil
}

func (s *SQLiteRemoteWitnessStore) stageFixture(ctx context.Context, old, next identityAnchorRecord, manifest identityBackupManifest, operationID [32]byte) error {
	if s == nil || s.db == nil || ctx == nil || ctx.Err() != nil {
		return ErrWitnessStore
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ErrWitnessStore
	}
	defer tx.Rollback()
	if err = stageWitnessTransitionTx(ctx, tx, old, next, manifest, operationID, s.controllerKey); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return ErrWitnessStore
	}
	got, err := s.Read(ctx, old.current.deployment)
	if err != nil || got != next {
		return ErrWitnessStore
	}
	return nil
}

func (s *SQLiteRemoteWitnessStore) finalizeFixture(ctx context.Context, pending, stable identityAnchorRecord, operationID [32]byte, proof witnessFinalizeProof) error {
	if s == nil || s.db == nil || ctx == nil || ctx.Err() != nil {
		return ErrWitnessStore
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ErrWitnessStore
	}
	defer tx.Rollback()
	if err = finalizeWitnessTransitionTx(ctx, tx, s, pending, stable, operationID, proof, s.controllerKey); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return ErrWitnessStore
	}
	got, err := s.Read(ctx, stable.current.deployment)
	if err != nil || got != stable {
		return ErrWitnessStore
	}
	return nil
}

func (s *SQLiteRemoteWitnessStore) signedTransitionFixture(ctx context.Context, r witnessTransitionRequest, m identityBackupManifest, proof witnessFinalizeProof, key ed25519.PrivateKey) (witnessTransitionReceipt, error) {
	fail := func() (witnessTransitionReceipt, error) { return witnessTransitionReceipt{}, ErrWitnessStore }
	if s == nil || !liveWitnessRequest(ctx) || r.witnessID != s.witnessID || len(key) != ed25519.PrivateKeySize {
		return fail()
	}
	pub := key.Public().(ed25519.PublicKey)
	if bytes.Equal(pub, s.controllerKey) || bytes.Equal(pub, make([]byte, ed25519.PublicKeySize)) {
		return fail()
	}
	raw, err := witnessTransitionMessage(r)
	if err != nil || len(s.controllerKey) != ed25519.PublicKeySize || !ed25519.Verify(s.controllerKey, raw, r.signature[:]) {
		return fail()
	}
	if !ed25519.Verify(pub, raw, ed25519.Sign(key, raw)) {
		return fail()
	}
	if !validAnchorStageTransition(identityAnchorRecord{current: r.pending.current}, r.pending, m) {
		return fail()
	}
	switch r.kind {
	case witnessPrepare:
		if proof != (witnessFinalizeProof{}) {
			return fail()
		}
		err = s.stageFixture(ctx, identityAnchorRecord{current: r.pending.current}, r.pending, m, r.operationID)
	case witnessFinalize:
		if proof.manifest != m {
			return fail()
		}
		err = s.finalizeFixture(ctx, r.pending, transitionExpected(r), r.operationID, proof)
	default:
		return fail()
	}
	if err != nil {
		return witnessTransitionReceipt{}, err
	}
	snapshot, err := s.signedReadFixture(ctx, r.pending.current.deployment, r.challenge, key)
	if err != nil || snapshot.record != transitionExpected(r) || snapshot.operationID != r.operationID {
		return fail()
	}
	digest, err := witnessTransitionDigest(r)
	if err != nil {
		return fail()
	}
	receipt := witnessTransitionReceipt{requestDigest: digest, snapshot: snapshot}
	receiptRaw, err := witnessTransitionReceiptMessage(receipt)
	if err != nil {
		return fail()
	}
	copy(receipt.signature[:], ed25519.Sign(key, receiptRaw))
	if ctx.Err() != nil || !ed25519.Verify(pub, receiptRaw, receipt.signature[:]) {
		return fail()
	}
	return receipt, nil
}
