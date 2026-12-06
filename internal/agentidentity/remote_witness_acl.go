package agentidentity

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "crypto/sha256"
 "database/sql"
 "encoding/binary"
)

type witnessControllerACLAction byte

const (
 witnessControllerRegister witnessControllerACLAction = 1
 witnessControllerRevoke witnessControllerACLAction = 2
)

const (
 witnessControllerPermissionRead uint32 = 1 << iota
 witnessControllerPermissionPrepare
 witnessControllerPermissionFinalize
 witnessControllerPermissionAll = witnessControllerPermissionRead | witnessControllerPermissionPrepare | witnessControllerPermissionFinalize
)

// The metadata controller key is the offline/operator authorization authority.
// Each deployment's online Controller signing key is stored separately here.
type witnessControllerACLRequest struct {
 action witnessControllerACLAction
 witnessID [32]byte
 deploymentID [32]byte
 controllerID [32]byte
 controllerURI string
 certificateSHA256 [32]byte
 signingKey [ed25519.PublicKeySize]byte
 permissions uint32
 expectedRevision uint64
 operationID [32]byte
}

type witnessControllerACLProof struct {
 request witnessControllerACLRequest
 signature [ed25519.SignatureSize]byte
}

type witnessControllerAuthorization struct {
 deploymentID [32]byte
 controllerID [32]byte
 controllerURI string
 certificateSHA256 [32]byte
 signingKey [ed25519.PublicKeySize]byte
 permissions uint32
 state string
 revision uint64
 aclRevision uint64
}

func witnessControllerACLMessage(r witnessControllerACLRequest) ([]byte,error) {
 if (r.action!=witnessControllerRegister && r.action!=witnessControllerRevoke) ||
  r.witnessID==([32]byte{}) || r.deploymentID==([32]byte{}) ||
  r.controllerID==([32]byte{}) || !validWitnessControllerURI(r.controllerURI,r.deploymentID,r.controllerID) || r.certificateSHA256==([32]byte{}) ||
  bytes.Equal(r.signingKey[:],make([]byte,ed25519.PublicKeySize)) ||
  r.permissions==0 || r.permissions & ^witnessControllerPermissionAll != 0 ||
  r.expectedRevision>uint64(maxIdentityStoreInt64-1) || r.operationID==([32]byte{}) {
  return nil,ErrWitnessStore
 }
 raw:=append([]byte("cifleet-witness-controller-acl-v2\x00"),byte(r.action))
 raw=append(raw,r.witnessID[:]...)
 raw=append(raw,r.deploymentID[:]...)
 raw=append(raw,r.controllerID[:]...)
 raw=binary.BigEndian.AppendUint16(raw,uint16(len(r.controllerURI)))
 raw=append(raw,[]byte(r.controllerURI)...)
 raw=append(raw,r.certificateSHA256[:]...)
 raw=append(raw,r.signingKey[:]...)
 raw=binary.BigEndian.AppendUint32(raw,r.permissions)
 raw=binary.BigEndian.AppendUint64(raw,r.expectedRevision)
 raw=append(raw,r.operationID[:]...)
 return raw,nil
}

func signWitnessControllerACL(r witnessControllerACLRequest,key ed25519.PrivateKey)(witnessControllerACLProof,error){
 if len(key)!=ed25519.PrivateKeySize || bytes.Equal(key.Public().(ed25519.PublicKey),r.signingKey[:]) {
  return witnessControllerACLProof{},ErrWitnessStore
 }
 raw,err:=witnessControllerACLMessage(r)
 if err!=nil{return witnessControllerACLProof{},err}
 p:=witnessControllerACLProof{request:r}
 copy(p.signature[:],ed25519.Sign(key,raw))
 return p,nil
}

const witnessACLStateConsistent = `
 typeof(remote_witness_acl_state_v1.deployment_id)='blob'
 AND length(remote_witness_acl_state_v1.deployment_id)=32
 AND remote_witness_acl_state_v1.deployment_id<>zeroblob(32)
 AND typeof(remote_witness_acl_state_v1.revision)='integer'
 AND remote_witness_acl_state_v1.revision>=0
 AND (
   (remote_witness_acl_state_v1.revision=0
    AND (SELECT count(*) FROM remote_witness_acl_operation_v1 o WHERE o.deployment_id=remote_witness_acl_state_v1.deployment_id)=0
    AND NOT EXISTS(SELECT 1 FROM remote_witness_controller_v1 c WHERE c.deployment_id=remote_witness_acl_state_v1.deployment_id))
   OR
   (remote_witness_acl_state_v1.revision>0
    AND (SELECT count(*) FROM remote_witness_acl_operation_v1 o WHERE o.deployment_id=remote_witness_acl_state_v1.deployment_id)=remote_witness_acl_state_v1.revision
    AND (SELECT COALESCE(min(revision),0) FROM remote_witness_acl_operation_v1 o WHERE o.deployment_id=remote_witness_acl_state_v1.deployment_id)=1
    AND (SELECT COALESCE(max(revision),0) FROM remote_witness_acl_operation_v1 o WHERE o.deployment_id=remote_witness_acl_state_v1.deployment_id)=remote_witness_acl_state_v1.revision
    AND EXISTS(SELECT 1 FROM remote_witness_controller_v1 c WHERE c.deployment_id=remote_witness_acl_state_v1.deployment_id))
 )
 AND NOT EXISTS (
      SELECT 1 FROM remote_witness_acl_operation_v1 o
      WHERE o.deployment_id=remote_witness_acl_state_v1.deployment_id
      AND (typeof(o.operation_id)<>'blob' OR length(o.operation_id)<>32 OR o.operation_id=zeroblob(32)
       OR typeof(o.revision)<>'integer' OR o.revision<1 OR o.revision>remote_witness_acl_state_v1.revision
       OR typeof(o.controller_id)<>'blob' OR length(o.controller_id)<>32 OR o.controller_id=zeroblob(32)
       OR o.action NOT IN ('REGISTER','REVOKE')
       OR typeof(o.payload_digest)<>'blob' OR length(o.payload_digest)<>32 OR o.payload_digest=zeroblob(32)
       OR NOT EXISTS(SELECT 1 FROM remote_witness_controller_v1 c WHERE c.deployment_id=o.deployment_id AND c.controller_id=o.controller_id)))
 AND NOT EXISTS (
      SELECT 1 FROM remote_witness_controller_v1 c
      WHERE c.deployment_id=remote_witness_acl_state_v1.deployment_id
      AND (typeof(c.controller_id)<>'blob' OR length(c.controller_id)<>32 OR c.controller_id=zeroblob(32)
       OR typeof(c.controller_uri_san)<>'text' OR length(c.controller_uri_san)<1 OR length(c.controller_uri_san)>512
       OR typeof(c.certificate_sha256)<>'blob' OR length(c.certificate_sha256)<>32 OR c.certificate_sha256=zeroblob(32)
       OR typeof(c.signing_key)<>'blob' OR length(c.signing_key)<>32 OR c.signing_key=zeroblob(32) OR c.signing_key=(SELECT controller_key FROM remote_witness_meta_v1 WHERE singleton=1)
       OR typeof(c.permissions)<>'integer' OR c.permissions<=0 OR (c.permissions & ~7)<>0
       OR c.state NOT IN ('ACTIVE','REVOKED') OR typeof(c.revision)<>'integer'
       OR c.revision<1 OR c.revision>remote_witness_acl_state_v1.revision
       OR NOT EXISTS(SELECT 1 FROM remote_witness_acl_operation_v1 o
          WHERE o.deployment_id=c.deployment_id AND o.controller_id=c.controller_id
          AND o.revision=c.revision AND o.action=CASE WHEN c.state='ACTIVE' THEN 'REGISTER' ELSE 'REVOKE' END)))
`

func (s *SQLiteRemoteWitnessStore) ApplyControllerAuthorization(ctx context.Context,p witnessControllerACLProof) error {
 fail:=func()error{return ErrWitnessStore}
 if s==nil||s.db==nil||ctx==nil||ctx.Err()!=nil{return fail()}
 r:=p.request
 raw,err:=witnessControllerACLMessage(r)
 if err!=nil||r.witnessID!=s.witnessID||len(s.controllerKey)!=ed25519.PublicKeySize||
  bytes.Equal(s.controllerKey,r.signingKey[:])||
  !ed25519.Verify(s.controllerKey,raw,p.signature[:]) {return fail()}
 payload:=append(append([]byte(nil),raw...),p.signature[:]...)
 digest:=sha256.Sum256(payload)

 tx,err:=s.db.BeginTx(ctx,nil)
 if err!=nil{return fail()}
 defer tx.Rollback()
 // Take SQLite's writer reservation before reading ACL state. This serializes
 // REGISTER/REVOKE with authenticated Stage/Finalize authorization.
 lock,err:=tx.ExecContext(ctx,`UPDATE remote_witness_acl_state_v1 SET revision=revision WHERE deployment_id=?`,r.deploymentID[:])
 if err!=nil{return fail()};locked,err:=lock.RowsAffected();if err!=nil||locked!=1{return fail()}

 var anchorState string
 if err=tx.QueryRowContext(ctx,`SELECT state FROM remote_witness_anchor_v1 WHERE deployment_id=? AND (`+witnessAnchorConsistent+`)`,r.deploymentID[:]).Scan(&anchorState);err!=nil{return fail()}
 if r.action==witnessControllerRegister && anchorState!="STABLE" {return fail()}

 var current int64
 err=tx.QueryRowContext(ctx,`SELECT revision FROM remote_witness_acl_state_v1 WHERE deployment_id=? AND (`+witnessACLStateConsistent+`)`,r.deploymentID[:]).Scan(&current)
 if err!=nil{return fail()}
 first:=current==0
 var usedOperations int
 if err=tx.QueryRowContext(ctx,`SELECT count(*) FROM remote_witness_acl_operation_v1 WHERE deployment_id=? AND operation_id=?`,r.deploymentID[:],r.operationID[:]).Scan(&usedOperations);err!=nil{return fail()}
 if usedOperations!=0{return ErrWitnessConflict}
 if r.action==witnessControllerRegister {
  var duplicate int
  if err=tx.QueryRowContext(ctx,`SELECT count(*) FROM remote_witness_controller_v1 WHERE deployment_id=? AND (controller_id=? OR controller_uri_san=? OR certificate_sha256=? OR signing_key=?)`,r.deploymentID[:],r.controllerID[:],r.controllerURI,r.certificateSHA256[:],r.signingKey[:]).Scan(&duplicate);err!=nil{return fail()}
  if duplicate!=0{return ErrWitnessConflict}
 }
 if first {
  if r.expectedRevision!=0 || r.action!=witnessControllerRegister {return ErrWitnessConflict}
  var controllers,operations int
  if tx.QueryRowContext(ctx,`SELECT count(*) FROM remote_witness_controller_v1 WHERE deployment_id=?`,r.deploymentID[:]).Scan(&controllers)!=nil ||
   tx.QueryRowContext(ctx,`SELECT count(*) FROM remote_witness_acl_operation_v1 WHERE deployment_id=?`,r.deploymentID[:]).Scan(&operations)!=nil ||
   controllers!=0 || operations!=0 {return fail()}
 } else if current<=0 || uint64(current)!=r.expectedRevision {
  return ErrWitnessConflict
 }
 if current>=maxIdentityStoreInt64{return ErrWitnessStore}
 next:=current+1
 if first {next=1}

 // The ACL revision row is provisioned atomically with the deployment anchor.
 // Its zero revision is a one-time uninitialized marker, never recreated on Open.
 res,e:=tx.ExecContext(ctx,`UPDATE remote_witness_acl_state_v1 SET revision=? WHERE deployment_id=? AND revision=? AND (`+witnessACLStateConsistent+`)`,next,r.deploymentID[:],current)
 if e!=nil{return fail()}
 n,e:=res.RowsAffected();if e!=nil{return fail()};if n!=1{return ErrWitnessConflict}
 switch r.action {
 case witnessControllerRegister:
  if _,err=tx.ExecContext(ctx,`INSERT INTO remote_witness_controller_v1(deployment_id,controller_id,controller_uri_san,certificate_sha256,signing_key,permissions,state,revision) VALUES(?,?,?,?,?,?,'ACTIVE',?)`,
   r.deploymentID[:],r.controllerID[:],r.controllerURI,r.certificateSHA256[:],r.signingKey[:],int64(r.permissions),next);err!=nil{return fail()}
 case witnessControllerRevoke:
  res,e:=tx.ExecContext(ctx,`UPDATE remote_witness_controller_v1 SET state='REVOKED',revision=? WHERE deployment_id=? AND controller_id=? AND controller_uri_san=? AND certificate_sha256=? AND signing_key=? AND permissions=? AND state='ACTIVE'`,
   next,r.deploymentID[:],r.controllerID[:],r.controllerURI,r.certificateSHA256[:],r.signingKey[:],int64(r.permissions))
  if e!=nil{return fail()}
  n,e:=res.RowsAffected();if e!=nil{return fail()};if n!=1{return ErrWitnessConflict}
 default:return fail()
 }
 action:="REGISTER"
 if r.action==witnessControllerRevoke {action="REVOKE"}
 if _,err=tx.ExecContext(ctx,`INSERT INTO remote_witness_acl_operation_v1(deployment_id,operation_id,revision,controller_id,action,payload_digest) VALUES(?,?,?,?,?,?)`,
  r.deploymentID[:],r.operationID[:],next,r.controllerID[:],action,digest[:]);err!=nil{return fail()}
 if err=tx.Commit();err!=nil{return fail()}

 got,err:=s.ReadControllerAuthorization(ctx,r.deploymentID,r.controllerID)
 if err!=nil||got.controllerURI!=r.controllerURI||got.revision!=uint64(next)||got.aclRevision!=uint64(next) {return fail()}
 if r.action==witnessControllerRegister && got.state!="ACTIVE" {return fail()}
 if r.action==witnessControllerRevoke && got.state!="REVOKED" {return fail()}
 return nil
}

func (s *SQLiteRemoteWitnessStore) ReadControllerAuthorization(ctx context.Context,deployment,controller [32]byte)(witnessControllerAuthorization,error){
 fail:=func()(witnessControllerAuthorization,error){return witnessControllerAuthorization{},ErrWitnessStore}
 if s==nil||s.db==nil||ctx==nil||ctx.Err()!=nil||deployment==([32]byte{})||controller==([32]byte{}){return fail()}
 tx,err:=s.db.BeginTx(ctx,&sql.TxOptions{ReadOnly:true});if err!=nil{return fail()}
 defer tx.Rollback()
 var out witnessControllerAuthorization
 var uri string
 var cert,signing []byte
 var permissions,revision,aclRevision int64
 err=tx.QueryRowContext(ctx,`SELECT c.controller_uri_san,c.certificate_sha256,c.signing_key,c.permissions,c.state,c.revision,remote_witness_acl_state_v1.revision
 FROM remote_witness_controller_v1 c
 JOIN remote_witness_acl_state_v1 ON remote_witness_acl_state_v1.deployment_id=c.deployment_id
 WHERE c.deployment_id=? AND c.controller_id=?
 AND (`+witnessACLStateConsistent+`)
 AND c.revision<=remote_witness_acl_state_v1.revision
 AND EXISTS(SELECT 1 FROM remote_witness_acl_operation_v1 o WHERE o.deployment_id=c.deployment_id AND o.controller_id=c.controller_id AND o.revision=c.revision AND o.action=CASE WHEN c.state='ACTIVE' THEN 'REGISTER' ELSE 'REVOKE' END)
 AND EXISTS(SELECT 1 FROM remote_witness_anchor_v1 WHERE remote_witness_anchor_v1.deployment_id=c.deployment_id AND (`+witnessAnchorConsistent+`))`,
 deployment[:],controller[:]).Scan(&uri,&cert,&signing,&permissions,&out.state,&revision,&aclRevision)
 if err!=nil||!validWitnessControllerURI(uri,deployment,controller)||len(cert)!=32||len(signing)!=ed25519.PublicKeySize||permissions<=0||permissions>int64(witnessControllerPermissionAll)||revision<=0||aclRevision<=0{return fail()}
 copy(out.deploymentID[:],deployment[:]);copy(out.controllerID[:],controller[:]);out.controllerURI=uri;copy(out.certificateSHA256[:],cert);copy(out.signingKey[:],signing)
 out.permissions=uint32(permissions);out.revision=uint64(revision);out.aclRevision=uint64(aclRevision)
 if out.state!="ACTIVE"&&out.state!="REVOKED"{return fail()}
 if err=tx.Commit();err!=nil{return fail()}
 return out,nil
}
