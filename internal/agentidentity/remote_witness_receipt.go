package agentidentity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"sync"
)

// A signed read is evidence of a single storage snapshot, not a lease,
// remote attestation, admission permit or proof of continued availability.
type witnessReadReceipt struct {
	witnessID [32]byte
	challenge [32]byte
	record identityAnchorRecord
	operationID [32]byte
	signature [ed25519.SignatureSize]byte
}

func witnessReadReceiptMessage(r witnessReadReceipt) ([]byte,error) {
	current := r.record.current
	if r.witnessID == ([32]byte{}) || r.challenge == ([32]byte{}) ||
		!current.valid() || current.revision > uint64(maxIdentityStoreInt64) {
		return nil,ErrWitnessStore
	}
	var state byte
	if r.record.stable() {
		if (current.revision == 1) != (r.operationID == ([32]byte{})) {
			return nil,ErrWitnessStore
		}
		state = 1
	} else {
		if !validAnchorFinalizeTransition(r.record, identityAnchorRecord{current:r.record.pending}) ||
			r.record.pending.revision > uint64(maxIdentityStoreInt64) ||
			r.operationID == ([32]byte{}) {
			return nil,ErrWitnessStore
		}
		state = 2
	}
	raw := append([]byte("cifleet-witness-read-receipt-v1\x00"),r.witnessID[:]...)
	raw = append(raw,r.challenge[:]...)
	raw = append(raw,current.deployment[:]...)
	raw = append(raw,state)
	raw = binary.BigEndian.AppendUint64(raw,current.revision)
	raw = append(raw,current.commitment[:]...)
	raw = binary.BigEndian.AppendUint64(raw,r.record.pending.revision)
	raw = append(raw,r.record.pending.commitment[:]...)
	raw = append(raw,r.operationID[:]...)
	return raw,nil
}

// The caller must supply an independently protected Witness signing key.
// The offline fixture has no key provisioning/rotation or transport auth.
func(s *SQLiteRemoteWitnessStore) signedRead(ctx context.Context,deployment,challenge [32]byte,key ed25519.PrivateKey)(witnessReadReceipt,error){
	if s==nil || ctx==nil || ctx.Err()!=nil || challenge==([32]byte{}) || len(key)!=ed25519.PrivateKeySize {
		return witnessReadReceipt{},ErrWitnessStore
	}
	pub:=key.Public().(ed25519.PublicKey)
	if bytes.Equal(pub,s.controllerKey) || bytes.Equal(pub,make([]byte,ed25519.PublicKeySize)) {
		return witnessReadReceipt{},ErrWitnessStore
	}
	record,operation,err:=s.readWitnessRecord(ctx,deployment)
	if err!=nil{return witnessReadReceipt{},err}
	r:=witnessReadReceipt{witnessID:s.witnessID,challenge:challenge,record:record,operationID:operation}
	raw,err:=witnessReadReceiptMessage(r)
	if err!=nil{return witnessReadReceipt{},err}
	copy(r.signature[:],ed25519.Sign(key,raw))
	if ctx.Err()!=nil || !ed25519.Verify(pub,raw,r.signature[:]) {
		return witnessReadReceipt{},ErrWitnessStore
	}
	return r,nil
}

// Controller-side one-shot verifier. Construct per request, with a pinned
// Witness public key from trusted configuration. Never copy or reuse it.
// RPC deadlines and transport authorization are separate future requirements.
type witnessReadChallenge struct {
	mu sync.Mutex
	used bool
	witnessID [32]byte
	deployment [32]byte
	nonce [32]byte
	key ed25519.PublicKey
}

func newWitnessReadChallenge(witnessID,deployment [32]byte,key ed25519.PublicKey)(*witnessReadChallenge,error){
	if witnessID==([32]byte{}) || deployment==([32]byte{}) || len(key)!=ed25519.PublicKeySize || bytes.Equal(key,make([]byte,ed25519.PublicKeySize)){
		return nil,ErrWitnessStore
	}
	c:=&witnessReadChallenge{witnessID:witnessID,deployment:deployment,key:append(ed25519.PublicKey(nil),key...)}
	if _,err:=rand.Read(c.nonce[:]);err!=nil || c.nonce==([32]byte{}){return nil,ErrWitnessStore}
	return c,nil
}

// Consume even on rejection: a failed or ambiguous request cannot be retried
// under the same challenge. PENDING is returned as evidence, never promoted.
func(c *witnessReadChallenge) consume(ctx context.Context,r witnessReadReceipt)(identityAnchorRecord,[32]byte,error){
	fail:=func()(identityAnchorRecord,[32]byte,error){return identityAnchorRecord{},[32]byte{},ErrWitnessStore}
	if c==nil{return fail()}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.used{return fail()}
	c.used=true
	if ctx==nil || ctx.Err()!=nil || r.witnessID!=c.witnessID || r.challenge!=c.nonce || r.record.current.deployment!=c.deployment{return fail()}
	raw,err:=witnessReadReceiptMessage(r)
	if err!=nil || len(c.key)!=ed25519.PublicKeySize || !ed25519.Verify(c.key,raw,r.signature[:]) || ctx.Err()!=nil{return fail()}
	return r.record,r.operationID,nil
}
