package agentidentity

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "database/sql"
 "errors"
)

var (
 ErrWitnessStore = errors.New("remote witness storage unavailable")
 ErrWitnessConflict = errors.New("remote witness compare-and-swap conflict")
)

// Version 4 is a disposable development schema. It binds each ACL row to an
// exact canonical Controller URI SAN; no automatic migration or DB recreation exists.
const witnessSchemaVersion = 4

type SQLiteRemoteWitnessStore struct {
 db *sql.DB
 witnessID [32]byte
 controllerKey ed25519.PublicKey // pinned offline operator authority; never an online transaction key
}

func validWitnessStoreArgs(ctx context.Context,db *sql.DB,witnessID [32]byte,controllerKey ed25519.PublicKey)bool{
 return ctx!=nil&&ctx.Err()==nil&&db!=nil&&witnessID!=([32]byte{})&&len(controllerKey)==ed25519.PublicKeySize&&!bytes.Equal(controllerKey,make([]byte,ed25519.PublicKeySize))
}


// Keep initialization and restart bound to the same exact reviewed schema.
var witnessDDL = []struct{name, sql string}{
 { "remote_witness_meta_v1", `CREATE TABLE remote_witness_meta_v1(singleton INTEGER PRIMARY KEY CHECK(singleton=1),schema_version INTEGER NOT NULL CHECK(schema_version=4),witness_id BLOB NOT NULL CHECK(typeof(witness_id)='blob' AND length(witness_id)=32),controller_key BLOB NOT NULL CHECK(typeof(controller_key)='blob' AND length(controller_key)=32))` },
 { "remote_witness_anchor_v1", `CREATE TABLE remote_witness_anchor_v1(deployment_id BLOB PRIMARY KEY NOT NULL CHECK(typeof(deployment_id)='blob' AND length(deployment_id)=32),revision INTEGER NOT NULL CHECK(typeof(revision)='integer' AND revision>0),commitment BLOB NOT NULL CHECK(typeof(commitment)='blob' AND length(commitment)=32),state TEXT NOT NULL CHECK(state IN ('STABLE','PENDING','RECOVERY_REQUIRED')),pending_revision INTEGER,pending_commitment BLOB,pending_operation_id BLOB,last_operation_id BLOB,CHECK((state='STABLE' AND pending_revision IS NULL AND pending_commitment IS NULL AND pending_operation_id IS NULL) OR (state IN ('PENDING','RECOVERY_REQUIRED') AND pending_revision IS NOT NULL AND typeof(pending_revision)='integer' AND pending_revision=revision+1 AND pending_commitment IS NOT NULL AND typeof(pending_commitment)='blob' AND length(pending_commitment)=32 AND pending_operation_id IS NOT NULL AND typeof(pending_operation_id)='blob' AND length(pending_operation_id)=32)))` },
 { "remote_witness_operation_v2", `CREATE TABLE remote_witness_operation_v2(deployment_id BLOB NOT NULL CHECK(typeof(deployment_id)='blob' AND length(deployment_id)=32),operation_id BLOB NOT NULL CHECK(typeof(operation_id)='blob' AND length(operation_id)=32),revision INTEGER NOT NULL CHECK(typeof(revision)='integer' AND revision>1),commitment BLOB NOT NULL CHECK(typeof(commitment)='blob' AND length(commitment)=32),PRIMARY KEY(deployment_id,operation_id),UNIQUE(deployment_id,revision))` },
 { "remote_witness_acl_state_v1", `CREATE TABLE remote_witness_acl_state_v1(deployment_id BLOB PRIMARY KEY NOT NULL CHECK(typeof(deployment_id)='blob' AND length(deployment_id)=32),revision INTEGER NOT NULL CHECK(typeof(revision)='integer' AND revision>=0))` },
 { "remote_witness_controller_v1", `CREATE TABLE remote_witness_controller_v1(deployment_id BLOB NOT NULL CHECK(typeof(deployment_id)='blob' AND length(deployment_id)=32),controller_id BLOB NOT NULL CHECK(typeof(controller_id)='blob' AND length(controller_id)=32),controller_uri_san TEXT NOT NULL CHECK(typeof(controller_uri_san)='text' AND length(controller_uri_san)>0 AND length(controller_uri_san)<=512),certificate_sha256 BLOB NOT NULL CHECK(typeof(certificate_sha256)='blob' AND length(certificate_sha256)=32),signing_key BLOB NOT NULL CHECK(typeof(signing_key)='blob' AND length(signing_key)=32),permissions INTEGER NOT NULL CHECK(typeof(permissions)='integer' AND permissions>0 AND (permissions & ~7)=0),state TEXT NOT NULL CHECK(state IN ('ACTIVE','REVOKED')),revision INTEGER NOT NULL CHECK(typeof(revision)='integer' AND revision>0),PRIMARY KEY(deployment_id,controller_id),UNIQUE(deployment_id,controller_uri_san),UNIQUE(deployment_id,certificate_sha256),UNIQUE(deployment_id,signing_key))` },
 { "remote_witness_acl_operation_v1", `CREATE TABLE remote_witness_acl_operation_v1(deployment_id BLOB NOT NULL CHECK(typeof(deployment_id)='blob' AND length(deployment_id)=32),operation_id BLOB NOT NULL CHECK(typeof(operation_id)='blob' AND length(operation_id)=32),revision INTEGER NOT NULL CHECK(typeof(revision)='integer' AND revision>0),controller_id BLOB NOT NULL CHECK(typeof(controller_id)='blob' AND length(controller_id)=32),action TEXT NOT NULL CHECK(action IN ('REGISTER','REVOKE')),payload_digest BLOB NOT NULL CHECK(typeof(payload_digest)='blob' AND length(payload_digest)=32),PRIMARY KEY(deployment_id,operation_id),UNIQUE(deployment_id,revision))` },
}

// The unique revision index plus a contiguous count and bounds establish
// that every accepted revision has an operation record. Both the current
// and pending tips must match their exact history row. This is consistency
// checking, not authentication of a maliciously rewritten whole database.
const witnessAnchorConsistent = `
 typeof(remote_witness_anchor_v1.deployment_id)='blob'
 AND length(remote_witness_anchor_v1.deployment_id)=32
 AND remote_witness_anchor_v1.deployment_id<>zeroblob(32)
 AND typeof(remote_witness_anchor_v1.revision)='integer'
 AND remote_witness_anchor_v1.revision>=1
 AND typeof(remote_witness_anchor_v1.commitment)='blob'
 AND length(remote_witness_anchor_v1.commitment)=32
 AND remote_witness_anchor_v1.commitment<>zeroblob(32)
 AND (
   (remote_witness_anchor_v1.revision=1 AND remote_witness_anchor_v1.last_operation_id IS NULL)
   OR (remote_witness_anchor_v1.revision>1 AND EXISTS (
      SELECT 1 FROM remote_witness_operation_v2 o
      WHERE o.deployment_id=remote_witness_anchor_v1.deployment_id
      AND o.revision=remote_witness_anchor_v1.revision
      AND o.commitment=remote_witness_anchor_v1.commitment
      AND o.operation_id=remote_witness_anchor_v1.last_operation_id))
 )
 AND (
   (remote_witness_anchor_v1.state='STABLE'
    AND remote_witness_anchor_v1.pending_revision IS NULL
    AND remote_witness_anchor_v1.pending_commitment IS NULL
    AND remote_witness_anchor_v1.pending_operation_id IS NULL)
   OR (remote_witness_anchor_v1.state IN ('PENDING','RECOVERY_REQUIRED')
    AND remote_witness_anchor_v1.revision<9223372036854775807
    AND remote_witness_anchor_v1.pending_revision=remote_witness_anchor_v1.revision+1
    AND EXISTS (
      SELECT 1 FROM remote_witness_operation_v2 o
      WHERE o.deployment_id=remote_witness_anchor_v1.deployment_id
      AND o.revision=remote_witness_anchor_v1.pending_revision
      AND o.commitment=remote_witness_anchor_v1.pending_commitment
      AND o.operation_id=remote_witness_anchor_v1.pending_operation_id))
 )
 AND (SELECT count(*) FROM remote_witness_operation_v2 o
      WHERE o.deployment_id=remote_witness_anchor_v1.deployment_id)
     = remote_witness_anchor_v1.revision-1
       + CASE WHEN remote_witness_anchor_v1.state IN ('PENDING','RECOVERY_REQUIRED') THEN 1 ELSE 0 END
 AND NOT EXISTS (
      SELECT 1 FROM remote_witness_operation_v2 o
      WHERE o.deployment_id=remote_witness_anchor_v1.deployment_id
      AND (typeof(o.revision)<>'integer' OR o.revision<2
       OR o.revision>remote_witness_anchor_v1.revision
          + CASE WHEN remote_witness_anchor_v1.state='PENDING' THEN 1 ELSE 0 END
       OR typeof(o.operation_id)<>'blob' OR length(o.operation_id)<>32 OR o.operation_id=zeroblob(32)
       OR typeof(o.commitment)<>'blob' OR length(o.commitment)<>32 OR o.commitment=zeroblob(32)))
`

func validateWitnessDatabase(ctx context.Context,tx *sql.Tx) error {
 var integrity string
 if err:=tx.QueryRowContext(ctx,`PRAGMA integrity_check`).Scan(&integrity);err!=nil||integrity!="ok"{return ErrWitnessStore}
 var count int
 if err:=tx.QueryRowContext(ctx,`SELECT count(*) FROM sqlite_master WHERE name NOT GLOB 'sqlite_*'`).Scan(&count);err!=nil||count!=len(witnessDDL){return ErrWitnessStore}
 for _,entry:=range witnessDDL{
  var ddl string
  if err:=tx.QueryRowContext(ctx,`SELECT sql FROM sqlite_master WHERE type='table' AND name=?`,entry.name).Scan(&ddl);err!=nil||ddl!=entry.sql{return ErrWitnessStore}
 }
 if err:=tx.QueryRowContext(ctx,`SELECT count(*) FROM remote_witness_operation_v2 o WHERE NOT EXISTS (SELECT 1 FROM remote_witness_anchor_v1 a WHERE a.deployment_id=o.deployment_id)`).Scan(&count);err!=nil||count!=0{return ErrWitnessStore}
 if err:=tx.QueryRowContext(ctx,`SELECT count(*) FROM remote_witness_anchor_v1 WHERE COALESCE((`+witnessAnchorConsistent+`),0)=0`).Scan(&count);err!=nil||count!=0{return ErrWitnessStore}
 if err:=tx.QueryRowContext(ctx,`SELECT count(*) FROM remote_witness_acl_state_v1 s WHERE typeof(s.deployment_id)<>'blob' OR length(s.deployment_id)<>32 OR s.deployment_id=zeroblob(32) OR typeof(s.revision)<>'integer' OR s.revision<0 OR NOT EXISTS(SELECT 1 FROM remote_witness_anchor_v1 WHERE remote_witness_anchor_v1.deployment_id=s.deployment_id AND COALESCE((`+witnessAnchorConsistent+`),0)=1) OR (s.revision=0 AND ((SELECT count(*) FROM remote_witness_acl_operation_v1 o WHERE o.deployment_id=s.deployment_id)<>0 OR EXISTS(SELECT 1 FROM remote_witness_controller_v1 c WHERE c.deployment_id=s.deployment_id))) OR (s.revision>0 AND ((SELECT count(*) FROM remote_witness_acl_operation_v1 o WHERE o.deployment_id=s.deployment_id)<>s.revision OR (SELECT COALESCE(min(revision),0) FROM remote_witness_acl_operation_v1 o WHERE o.deployment_id=s.deployment_id)<>1 OR (SELECT COALESCE(max(revision),0) FROM remote_witness_acl_operation_v1 o WHERE o.deployment_id=s.deployment_id)<>s.revision OR NOT EXISTS(SELECT 1 FROM remote_witness_controller_v1 c WHERE c.deployment_id=s.deployment_id)))`).Scan(&count);err!=nil||count!=0{return ErrWitnessStore}
 if err:=tx.QueryRowContext(ctx,`SELECT count(*) FROM remote_witness_anchor_v1 a WHERE NOT EXISTS(SELECT 1 FROM remote_witness_acl_state_v1 s WHERE s.deployment_id=a.deployment_id)`).Scan(&count);err!=nil||count!=0{return ErrWitnessStore}
 if err:=tx.QueryRowContext(ctx,`SELECT count(*) FROM remote_witness_controller_v1 c WHERE typeof(c.deployment_id)<>'blob' OR length(c.deployment_id)<>32 OR c.deployment_id=zeroblob(32) OR typeof(c.controller_id)<>'blob' OR length(c.controller_id)<>32 OR c.controller_id=zeroblob(32) OR typeof(c.controller_uri_san)<>'text' OR length(c.controller_uri_san)<1 OR length(c.controller_uri_san)>512 OR typeof(c.certificate_sha256)<>'blob' OR length(c.certificate_sha256)<>32 OR c.certificate_sha256=zeroblob(32) OR typeof(c.signing_key)<>'blob' OR length(c.signing_key)<>32 OR c.signing_key=zeroblob(32) OR c.signing_key=(SELECT controller_key FROM remote_witness_meta_v1 WHERE singleton=1) OR typeof(c.permissions)<>'integer' OR c.permissions<=0 OR (c.permissions & ~7)<>0 OR c.state NOT IN ('ACTIVE','REVOKED') OR typeof(c.revision)<>'integer' OR c.revision<1 OR NOT EXISTS(SELECT 1 FROM remote_witness_acl_state_v1 s WHERE s.deployment_id=c.deployment_id AND c.revision<=s.revision) OR NOT EXISTS(SELECT 1 FROM remote_witness_acl_operation_v1 o WHERE o.deployment_id=c.deployment_id AND o.controller_id=c.controller_id AND o.revision=c.revision AND o.action=CASE WHEN c.state='ACTIVE' THEN 'REGISTER' ELSE 'REVOKE' END)`).Scan(&count);err!=nil||count!=0{return ErrWitnessStore}
 if err:=tx.QueryRowContext(ctx,`SELECT count(*) FROM remote_witness_acl_operation_v1 o WHERE typeof(o.deployment_id)<>'blob' OR length(o.deployment_id)<>32 OR o.deployment_id=zeroblob(32) OR typeof(o.operation_id)<>'blob' OR length(o.operation_id)<>32 OR o.operation_id=zeroblob(32) OR typeof(o.revision)<>'integer' OR o.revision<1 OR typeof(o.controller_id)<>'blob' OR length(o.controller_id)<>32 OR o.controller_id=zeroblob(32) OR o.action NOT IN ('REGISTER','REVOKE') OR typeof(o.payload_digest)<>'blob' OR length(o.payload_digest)<>32 OR o.payload_digest=zeroblob(32) OR NOT EXISTS(SELECT 1 FROM remote_witness_acl_state_v1 s WHERE s.deployment_id=o.deployment_id AND o.revision<=s.revision) OR NOT EXISTS(SELECT 1 FROM remote_witness_controller_v1 c WHERE c.deployment_id=o.deployment_id AND c.controller_id=o.controller_id)`).Scan(&count);err!=nil||count!=0{return ErrWitnessStore}
 rows,err:=tx.QueryContext(ctx,`SELECT deployment_id,controller_id,controller_uri_san FROM remote_witness_controller_v1`)
 if err!=nil{return ErrWitnessStore}
 for rows.Next(){
  var deploymentRaw,controllerRaw []byte
  var uri string
  if rows.Scan(&deploymentRaw,&controllerRaw,&uri)!=nil||len(deploymentRaw)!=32||len(controllerRaw)!=32{
   _=rows.Close();return ErrWitnessStore
  }
  var deployment,controller [32]byte
  copy(deployment[:],deploymentRaw);copy(controller[:],controllerRaw)
  if !validWitnessControllerURI(uri,deployment,controller){_=rows.Close();return ErrWitnessStore}
 }
 if rows.Err()!=nil{_=rows.Close();return ErrWitnessStore}
 if rows.Close()!=nil{return ErrWitnessStore}
 return nil
}

// InitSQLiteRemoteWitnessStore is an explicit operator-only initialization
// primitive for a fresh, independently protected database. Never call it
// automatically after an Open failure.
func InitSQLiteRemoteWitnessStore(ctx context.Context,db *sql.DB,witnessID [32]byte,controllerKey ed25519.PublicKey)(*SQLiteRemoteWitnessStore,error){
 if !validWitnessStoreArgs(ctx,db,witnessID,controllerKey){return nil,ErrWitnessStore}
 tx,err:=db.BeginTx(ctx,nil);if err!=nil{return nil,ErrWitnessStore}
 defer tx.Rollback()
 var count int
 if err=tx.QueryRowContext(ctx,`SELECT count(*) FROM sqlite_master WHERE name NOT GLOB 'sqlite_*'`).Scan(&count);err!=nil||count!=0{return nil,ErrWitnessStore}
 for _,entry:=range witnessDDL{if _,err=tx.ExecContext(ctx,entry.sql);err!=nil{return nil,ErrWitnessStore}}
 if _,err=tx.ExecContext(ctx,`INSERT INTO remote_witness_meta_v1(singleton,schema_version,witness_id,controller_key) VALUES(1,?,?,?)`,witnessSchemaVersion,witnessID[:],[]byte(controllerKey));err!=nil{return nil,ErrWitnessStore}
 if err=tx.Commit();err!=nil{return nil,ErrWitnessStore}
 return OpenSQLiteRemoteWitnessStore(ctx,db,witnessID,controllerKey)
}

// Open validates an existing schema and pinned public key without creating
// tables, inserting metadata, or replacing keys.
func OpenSQLiteRemoteWitnessStore(ctx context.Context,db *sql.DB,witnessID [32]byte,controllerKey ed25519.PublicKey)(*SQLiteRemoteWitnessStore,error){
 if !validWitnessStoreArgs(ctx,db,witnessID,controllerKey){return nil,ErrWitnessStore}
 tx,err:=db.BeginTx(ctx,&sql.TxOptions{ReadOnly:true});if err!=nil{return nil,ErrWitnessStore}
 defer tx.Rollback()
 var count,version int
 var storedID,storedKey []byte
 if err=tx.QueryRowContext(ctx,`SELECT count(*) FROM remote_witness_meta_v1`).Scan(&count);err!=nil||count!=1{return nil,ErrWitnessStore}
 if err=tx.QueryRowContext(ctx,`SELECT schema_version,witness_id,controller_key FROM remote_witness_meta_v1 WHERE singleton=1`).Scan(&version,&storedID,&storedKey);err!=nil||version!=witnessSchemaVersion||!bytes.Equal(storedID,witnessID[:])||!bytes.Equal(storedKey,controllerKey){return nil,ErrWitnessStore}
 if err=validateWitnessDatabase(ctx,tx);err!=nil{return nil,err}
 if err=tx.Commit();err!=nil{return nil,ErrWitnessStore}
 return &SQLiteRemoteWitnessStore{db:db,witnessID:witnessID,controllerKey:append(ed25519.PublicKey(nil),controllerKey...)},nil
}

func(s *SQLiteRemoteWitnessStore)Provision(ctx context.Context,initial identityBackupAnchor)error{
 if s==nil||s.db==nil||ctx==nil||ctx.Err()!=nil||!initial.valid()||initial.revision!=1{return ErrWitnessStore}
 tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return ErrWitnessStore}
 defer tx.Rollback()
 res,err:=tx.ExecContext(ctx,`INSERT INTO remote_witness_anchor_v1(deployment_id,revision,commitment,state) SELECT ?,?,?,'STABLE' WHERE NOT EXISTS (SELECT 1 FROM remote_witness_operation_v2 WHERE deployment_id=?) AND NOT EXISTS (SELECT 1 FROM remote_witness_acl_state_v1 WHERE deployment_id=?) ON CONFLICT(deployment_id) DO NOTHING`,initial.deployment[:],int64(initial.revision),initial.commitment[:],initial.deployment[:],initial.deployment[:])
 if err!=nil{return ErrWitnessStore}
 n,err:=res.RowsAffected();if err!=nil||n!=1{return ErrWitnessConflict}
 if _,err=tx.ExecContext(ctx,`INSERT INTO remote_witness_acl_state_v1(deployment_id,revision) VALUES(?,0)`,initial.deployment[:]);err!=nil{return ErrWitnessStore}
 if err=tx.Commit();err!=nil{return ErrWitnessStore}
 return nil
}

func(s *SQLiteRemoteWitnessStore)Read(ctx context.Context,deployment [32]byte)(identityAnchorRecord,error){
 record,_,err:=s.readWitnessRecord(ctx,deployment)
 return record,err
}

type witnessRecordQueryer interface {
 QueryRowContext(context.Context,string,...any)*sql.Row
}

// Read the anchor and its operation ID in the same guarded SELECT snapshot.
// The queryer may be a DB or the write transaction that just changed the anchor.
func readWitnessRecordQuery(ctx context.Context,q witnessRecordQueryer,deployment [32]byte)(identityAnchorRecord,[32]byte,error){
 var operation [32]byte
 fail:=func()(identityAnchorRecord,[32]byte,error){return identityAnchorRecord{},[32]byte{},ErrWitnessStore}
 if q==nil||ctx==nil||ctx.Err()!=nil||deployment==([32]byte{}){return fail()}
 var revision int64;var commitment []byte;var state string;var pr sql.NullInt64;var pc,po,last []byte
 err:=q.QueryRowContext(ctx,`SELECT revision,commitment,state,pending_revision,pending_commitment,pending_operation_id,last_operation_id FROM remote_witness_anchor_v1 WHERE deployment_id=? AND (`+witnessAnchorConsistent+`)`,deployment[:]).Scan(&revision,&commitment,&state,&pr,&pc,&po,&last)
 if err!=nil||revision<=0||len(commitment)!=32{return fail()}
 current:=identityBackupAnchor{deployment:deployment,revision:uint64(revision)};copy(current.commitment[:],commitment)
 if !current.valid(){return fail()}
 if state=="STABLE"{
  if pr.Valid||len(pc)!=0||len(po)!=0{return fail()}
  if revision==1{if len(last)!=0{return fail()}}else{
   if len(last)!=32{return fail()};copy(operation[:],last);if operation==([32]byte{}){return fail()}
  }
  return identityAnchorRecord{current:current},operation,nil
 }
 if state!="PENDING"||revision==maxIdentityStoreInt64||!pr.Valid||pr.Int64!=revision+1||len(pc)!=32||len(po)!=32{return fail()}
 pending:=identityBackupAnchor{deployment:deployment,revision:uint64(pr.Int64)}
 copy(pending.commitment[:],pc)
 copy(operation[:],po)
 if !pending.valid()||operation==([32]byte{}){return fail()}
 return identityAnchorRecord{current:current,pending:pending},operation,nil
}

func(s *SQLiteRemoteWitnessStore)readWitnessRecord(ctx context.Context,deployment [32]byte)(identityAnchorRecord,[32]byte,error){
 if s==nil||s.db==nil{return identityAnchorRecord{},[32]byte{},ErrWitnessStore}
 return readWitnessRecordQuery(ctx,s.db,deployment)
}

// stageWitnessTransitionTx applies a Prepare CAS inside the caller's transaction.
// The signing key must come from the transaction-bound per-deployment ACL.
func stageWitnessTransitionTx(ctx context.Context,tx *sql.Tx,old,next identityAnchorRecord,manifest identityBackupManifest,operationID [32]byte,signingKey ed25519.PublicKey)error{
 if tx==nil||ctx==nil||ctx.Err()!=nil||len(signingKey)!=ed25519.PublicKeySize||operationID==([32]byte{})||next.pending.revision>uint64(maxIdentityStoreInt64)||!validAnchorStageTransition(old,next,manifest){return ErrWitnessStore}
 raw,err:=manifest.message();if err!=nil||!ed25519.Verify(signingKey,raw,manifest.signature[:]){return ErrWitnessStore}
 res,err:=tx.ExecContext(ctx,`UPDATE remote_witness_anchor_v1 SET state='PENDING',pending_revision=?,pending_commitment=?,pending_operation_id=? WHERE deployment_id=? AND revision=? AND commitment=? AND state='STABLE' AND (`+witnessAnchorConsistent+`)`,int64(next.pending.revision),next.pending.commitment[:],operationID[:],old.current.deployment[:],int64(old.current.revision),old.current.commitment[:])
 if err!=nil{return ErrWitnessStore};n,err:=res.RowsAffected();if err!=nil||n!=1{return ErrWitnessConflict}
 res,err=tx.ExecContext(ctx,`INSERT INTO remote_witness_operation_v2(deployment_id,operation_id,revision,commitment) VALUES(?,?,?,?) ON CONFLICT DO NOTHING`,old.current.deployment[:],operationID[:],int64(next.pending.revision),next.pending.commitment[:])
 if err!=nil{return ErrWitnessStore};n,err=res.RowsAffected();if err!=nil||n!=1{return ErrWitnessConflict}
 return nil
}

// finalizeWitnessTransitionTx applies a Finalize CAS inside the caller's
// transaction using the same per-deployment signing key as authorization.
func finalizeWitnessTransitionTx(ctx context.Context,tx *sql.Tx,s *SQLiteRemoteWitnessStore,pending,stable identityAnchorRecord,operationID [32]byte,proof witnessFinalizeProof,signingKey ed25519.PublicKey)error{
 if s==nil||tx==nil||ctx==nil||ctx.Err()!=nil||len(signingKey)!=ed25519.PublicKeySize||operationID==([32]byte{})||stable.current.revision>uint64(maxIdentityStoreInt64)||!validAnchorFinalizeTransition(pending,stable){return ErrWitnessStore}
 if verifyWitnessFinalizeProof(s.witnessID,pending,operationID,proof,signingKey)!=nil{return ErrWitnessStore}
 res,err:=tx.ExecContext(ctx,`UPDATE remote_witness_anchor_v1 SET revision=?,commitment=?,state='STABLE',pending_revision=NULL,pending_commitment=NULL,pending_operation_id=NULL,last_operation_id=? WHERE deployment_id=? AND revision=? AND commitment=? AND state='PENDING' AND pending_revision=? AND pending_commitment=? AND pending_operation_id=? AND (`+witnessAnchorConsistent+`)`,int64(stable.current.revision),stable.current.commitment[:],operationID[:],pending.current.deployment[:],int64(pending.current.revision),pending.current.commitment[:],int64(pending.pending.revision),pending.pending.commitment[:],operationID[:])
 if err!=nil{return ErrWitnessStore};n,err:=res.RowsAffected();if err!=nil||n!=1{return ErrWitnessConflict}
 return nil
}

