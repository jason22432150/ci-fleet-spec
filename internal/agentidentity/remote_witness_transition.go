package agentidentity

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "crypto/rand"
 "crypto/sha256"
 "encoding/binary"
 "sync"
)

type witnessTransitionKind byte
const (
 witnessPrepare witnessTransitionKind = 1
 witnessFinalize witnessTransitionKind = 2
)

// The signed request binds the entire transition to a specific Witness and
// a fresh request challenge. The candidate commitment binds the manifest.
type witnessTransitionRequest struct {
 kind witnessTransitionKind
 witnessID, challenge, operationID [32]byte
 pending identityAnchorRecord
 signature [ed25519.SignatureSize]byte
}

type witnessTransitionReceipt struct {
 requestDigest [32]byte
 snapshot witnessReadReceipt
 signature [ed25519.SignatureSize]byte
}

func witnessTransitionMessage(r witnessTransitionRequest)([]byte,error){
 if (r.kind!=witnessPrepare&&r.kind!=witnessFinalize)||r.witnessID==([32]byte{})||r.challenge==([32]byte{})||r.operationID==([32]byte{})||
 !validAnchorFinalizeTransition(r.pending,identityAnchorRecord{current:r.pending.pending})||r.pending.pending.revision>uint64(maxIdentityStoreInt64){return nil,ErrWitnessStore}
 raw:=append([]byte("cifleet-witness-transition-request-v1\x00"),byte(r.kind))
 raw=append(raw,r.witnessID[:]...)
 raw=append(raw,r.challenge[:]...)
 raw=append(raw,r.operationID[:]...)
 raw=append(raw,r.pending.current.deployment[:]...)
 raw=binary.BigEndian.AppendUint64(raw,r.pending.current.revision)
 raw=append(raw,r.pending.current.commitment[:]...)
 raw=binary.BigEndian.AppendUint64(raw,r.pending.pending.revision)
 raw=append(raw,r.pending.pending.commitment[:]...)
 return raw,nil
}

func witnessTransitionDigest(r witnessTransitionRequest)([32]byte,error){
 raw,err:=witnessTransitionMessage(r);if err!=nil{return [32]byte{},err}
 return sha256.Sum256(append(raw,r.signature[:]...)),nil
}

func witnessTransitionReceiptMessage(r witnessTransitionReceipt)([]byte,error){
 if r.requestDigest==([32]byte{}){return nil,ErrWitnessStore}
 raw,err:=witnessReadReceiptMessage(r.snapshot);if err!=nil{return nil,err}
 out:=append([]byte("cifleet-witness-transition-receipt-v1\x00"),r.requestDigest[:]...)
 out=append(out,raw...)
 out=append(out,r.snapshot.signature[:]...)
 return out,nil
}

func transitionExpected(r witnessTransitionRequest)identityAnchorRecord{
 if r.kind==witnessPrepare{return r.pending}
 return identityAnchorRecord{current:r.pending.pending}
}

func liveWitnessRequest(ctx context.Context)bool{
 if ctx==nil||ctx.Err()!=nil{return false}
 _,ok:=ctx.Deadline()
 return ok
}

// A bounded Controller-side request. The original request context is retained
// so a caller cannot extend the verification window with a different context.
// Do not copy. A failed or successful verification consumes the request.
type witnessTransitionAttempt struct {
 mu sync.Mutex
 used bool
 ctx context.Context
 request witnessTransitionRequest
 witnessKey ed25519.PublicKey
}

func newWitnessTransitionAttempt(ctx context.Context,kind witnessTransitionKind,wid,op [32]byte,pending identityAnchorRecord,controller ed25519.PrivateKey,witness ed25519.PublicKey)(*witnessTransitionAttempt,error){
 if !liveWitnessRequest(ctx)||len(controller)!=ed25519.PrivateKeySize||len(witness)!=ed25519.PublicKeySize||
 bytes.Equal(witness,make([]byte,ed25519.PublicKeySize))||bytes.Equal(controller.Public().(ed25519.PublicKey),witness){return nil,ErrWitnessStore}
 r:=witnessTransitionRequest{kind:kind,witnessID:wid,operationID:op,pending:pending}
 if _,err:=rand.Read(r.challenge[:]);err!=nil{return nil,ErrWitnessStore}
 raw,err:=witnessTransitionMessage(r);if err!=nil{return nil,err}
 copy(r.signature[:],ed25519.Sign(controller,raw))
 return &witnessTransitionAttempt{ctx:ctx,request:r,witnessKey:append(ed25519.PublicKey(nil),witness...)},nil
}

func(a *witnessTransitionAttempt)consume(receipt witnessTransitionReceipt)error{
 if a==nil{return ErrWitnessStore}
 a.mu.Lock();defer a.mu.Unlock()
 if a.used{return ErrWitnessStore};a.used=true
 if !liveWitnessRequest(a.ctx){return ErrWitnessStore}
 digest,err:=witnessTransitionDigest(a.request);if err!=nil||receipt.requestDigest!=digest{return ErrWitnessStore}
 snap:=receipt.snapshot
 if snap.witnessID!=a.request.witnessID||snap.challenge!=a.request.challenge||snap.operationID!=a.request.operationID||snap.record!=transitionExpected(a.request){return ErrWitnessStore}
 if len(a.witnessKey)!=ed25519.PublicKeySize{return ErrWitnessStore}
 raw,err:=witnessReadReceiptMessage(snap);if err!=nil||!ed25519.Verify(a.witnessKey,raw,snap.signature[:]){return ErrWitnessStore}
 raw,err=witnessTransitionReceiptMessage(receipt)
 if err!=nil||!ed25519.Verify(a.witnessKey,raw,receipt.signature[:])||a.ctx.Err()!=nil{return ErrWitnessStore}
 return nil
}

// Offline service boundary: authentication and exact CAS before signing a
// fresh readback. A lost or mismatched response never authorizes a retry.
// Network authentication, key provisioning and deployment ACLs are separate.
func(s *SQLiteRemoteWitnessStore) signedTransition(ctx context.Context,r witnessTransitionRequest,m identityBackupManifest,proof witnessFinalizeProof,key ed25519.PrivateKey)(witnessTransitionReceipt,error){
 fail:=func()(witnessTransitionReceipt,error){return witnessTransitionReceipt{},ErrWitnessStore}
 if s==nil||!liveWitnessRequest(ctx)||r.witnessID!=s.witnessID||len(key)!=ed25519.PrivateKeySize{return fail()}
 pub:=key.Public().(ed25519.PublicKey)
 if bytes.Equal(pub,s.controllerKey)||bytes.Equal(pub,make([]byte,ed25519.PublicKeySize)){return fail()}
 raw,err:=witnessTransitionMessage(r)
 if err!=nil||len(s.controllerKey)!=ed25519.PublicKeySize||!ed25519.Verify(s.controllerKey,raw,r.signature[:]){return fail()}
 // Validate the actual private key before any durable state change.
 if !ed25519.Verify(pub,raw,ed25519.Sign(key,raw)){return fail()}
 if !validAnchorStageTransition(identityAnchorRecord{current:r.pending.current},r.pending,m){return fail()}
 switch r.kind{
 case witnessPrepare:
  if proof!=(witnessFinalizeProof{}){return fail()}
  err=s.Stage(ctx,identityAnchorRecord{current:r.pending.current},r.pending,m,r.operationID)
 case witnessFinalize:
  if proof.manifest!=m{return fail()}
  err=s.Finalize(ctx,r.pending,transitionExpected(r),r.operationID,proof)
 default:return fail()
 }
 if err!=nil{return witnessTransitionReceipt{},err}
 snap,err:=s.signedRead(ctx,r.pending.current.deployment,r.challenge,key)
 if err!=nil||snap.record!=transitionExpected(r)||snap.operationID!=r.operationID{return fail()}
 digest,err:=witnessTransitionDigest(r);if err!=nil{return fail()}
 receipt:=witnessTransitionReceipt{requestDigest:digest,snapshot:snap}
 raw,err=witnessTransitionReceiptMessage(receipt);if err!=nil{return fail()}
 copy(receipt.signature[:],ed25519.Sign(key,raw))
 if ctx.Err()!=nil||!ed25519.Verify(pub,raw,receipt.signature[:]){return fail()}
 return receipt,nil
}
