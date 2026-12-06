package agentidentity

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "crypto/tls"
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
// signedTransition is the only authenticated Witness transition boundary.
// The server-side TLS connection supplies identity; request fields never do.
// Authorization, transaction-key verification, anchor CAS and the signed
// readback snapshot share one SQLite write transaction. The receipt is returned
// only after that transaction commits successfully.
func(s *SQLiteRemoteWitnessStore) signedTransition(ctx context.Context,peer *tls.Conn,r witnessTransitionRequest,m identityBackupManifest,proof witnessFinalizeProof,key ed25519.PrivateKey)(witnessTransitionReceipt,error){
 fail:=func()(witnessTransitionReceipt,error){return witnessTransitionReceipt{},ErrWitnessStore}
 if s==nil||s.db==nil||!liveWitnessRequest(ctx)||r.witnessID!=s.witnessID||len(key)!=ed25519.PrivateKeySize{return fail()}
 witnessPublic:=key.Public().(ed25519.PublicKey)
 if bytes.Equal(witnessPublic,s.controllerKey)||bytes.Equal(witnessPublic,make([]byte,ed25519.PublicKeySize)){return fail()}
 principal,err:=witnessTLSPrincipalFromConn(peer)
 if err!=nil||principal.deploymentID!=r.pending.current.deployment{return fail()}
 if principal.hasEd25519CertificateKey &&
  (bytes.Equal(principal.certificateEd25519Key[:],s.controllerKey)||bytes.Equal(principal.certificateEd25519Key[:],witnessPublic)){return fail()}
 raw,err:=witnessTransitionMessage(r)
 if err!=nil||!validAnchorStageTransition(identityAnchorRecord{current:r.pending.current},r.pending,m){return fail()}
 permission:=uint32(0)
 switch r.kind{
 case witnessPrepare:
  if proof!=(witnessFinalizeProof{}){return fail()}
  permission=witnessControllerPermissionPrepare
 case witnessFinalize:
  if proof.manifest!=m{return fail()}
  permission=witnessControllerPermissionFinalize
 default:
  return fail()
 }

 tx,err:=s.db.BeginTx(ctx,nil)
 if err!=nil{return fail()}
 defer tx.Rollback()
 authorization,err:=s.authorizeControllerTx(ctx,tx,principal,permission)
 if err!=nil{return fail()}
 onlineKey:=ed25519.PublicKey(authorization.signingKey[:])
 if bytes.Equal(witnessPublic,onlineKey)||!ed25519.Verify(onlineKey,raw,r.signature[:]){return fail()}
 if !ed25519.Verify(witnessPublic,raw,ed25519.Sign(key,raw)){return fail()}

 switch r.kind{
 case witnessPrepare:
  err=stageWitnessTransitionTx(ctx,tx,identityAnchorRecord{current:r.pending.current},r.pending,m,r.operationID,onlineKey)
 case witnessFinalize:
  err=finalizeWitnessTransitionTx(ctx,tx,s,r.pending,transitionExpected(r),r.operationID,proof,onlineKey)
 }
 if err!=nil{return witnessTransitionReceipt{},err}

 // Read our own writes before commit so the receipt cannot race a subsequent
 // Finalize/Prepare. A failed commit never releases this signed receipt.
 record,operation,err:=readWitnessRecordQuery(ctx,tx,principal.deploymentID)
 if err!=nil||record!=transitionExpected(r)||operation!=r.operationID{return fail()}
 snapshot:=witnessReadReceipt{witnessID:s.witnessID,challenge:r.challenge,record:record,operationID:operation}
 snapshotRaw,err:=witnessReadReceiptMessage(snapshot)
 if err!=nil{return fail()}
 copy(snapshot.signature[:],ed25519.Sign(key,snapshotRaw))
 if !ed25519.Verify(witnessPublic,snapshotRaw,snapshot.signature[:]){return fail()}
 digest,err:=witnessTransitionDigest(r)
 if err!=nil{return fail()}
 receipt:=witnessTransitionReceipt{requestDigest:digest,snapshot:snapshot}
 receiptRaw,err:=witnessTransitionReceiptMessage(receipt)
 if err!=nil{return fail()}
 copy(receipt.signature[:],ed25519.Sign(key,receiptRaw))
 if ctx.Err()!=nil||!ed25519.Verify(witnessPublic,receiptRaw,receipt.signature[:]){return fail()}
 if err=tx.Commit();err!=nil{return fail()}
 if ctx.Err()!=nil{return fail()}
 return receipt,nil
}
