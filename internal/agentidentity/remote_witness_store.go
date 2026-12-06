package agentidentity

import (
 "context"
 "crypto/ed25519"
 "database/sql"
 "errors"
)

var (
 ErrWitnessStore = errors.New("remote witness storage unavailable")
 ErrWitnessConflict = errors.New("remote witness compare-and-swap conflict")
)

const witnessSchemaVersion = 1

type SQLiteRemoteWitnessStore struct { db *sql.DB; witnessID [32]byte; controllerKey ed25519.PublicKey }

func OpenSQLiteRemoteWitnessStore(ctx context.Context,db *sql.DB,witnessID [32]byte,controllerKey ed25519.PublicKey)(*SQLiteRemoteWitnessStore,error){
 if ctx==nil||ctx.Err()!=nil||db==nil||witnessID==([32]byte{})||len(controllerKey)!=ed25519.PublicKeySize{return nil,ErrWitnessStore}
 tx,err:=db.BeginTx(ctx,nil);if err!=nil{return nil,ErrWitnessStore}
 fail:=func()(*SQLiteRemoteWitnessStore,error){_ = tx.Rollback();return nil,ErrWitnessStore}
 for _,q:=range []string{
 `CREATE TABLE IF NOT EXISTS remote_witness_meta_v1(singleton INTEGER PRIMARY KEY CHECK(singleton=1),schema_version INTEGER NOT NULL CHECK(schema_version=1),witness_id BLOB NOT NULL CHECK(length(witness_id)=32))`,
 `CREATE TABLE IF NOT EXISTS remote_witness_anchor_v1(deployment_id BLOB PRIMARY KEY NOT NULL CHECK(length(deployment_id)=32),revision INTEGER NOT NULL CHECK(revision>0),commitment BLOB NOT NULL CHECK(length(commitment)=32),state TEXT NOT NULL CHECK(state IN ('STABLE','PENDING','RECOVERY_REQUIRED')),pending_revision INTEGER,pending_commitment BLOB,pending_operation_id BLOB,last_operation_id BLOB,CHECK((state='STABLE' AND pending_revision IS NULL AND pending_commitment IS NULL AND pending_operation_id IS NULL) OR (state='PENDING' AND pending_revision=revision+1 AND length(pending_commitment)=32 AND length(pending_operation_id)=32) OR (state='RECOVERY_REQUIRED' AND pending_revision IS NOT NULL AND pending_commitment IS NOT NULL AND pending_operation_id IS NOT NULL)))`,
 }{if _,err=tx.ExecContext(ctx,q);err!=nil{return fail()}}
 _,err=tx.ExecContext(ctx,`INSERT INTO remote_witness_meta_v1(singleton,schema_version,witness_id) VALUES(1,?,?) ON CONFLICT(singleton) DO NOTHING`,witnessSchemaVersion,witnessID[:]);if err!=nil{return fail()}
 var version int;var stored []byte
 if err=tx.QueryRowContext(ctx,`SELECT schema_version,witness_id FROM remote_witness_meta_v1 WHERE singleton=1`).Scan(&version,&stored);err!=nil||version!=witnessSchemaVersion||len(stored)!=32||string(stored)!=string(witnessID[:]){return fail()}
 if err=tx.Commit();err!=nil{return nil,ErrWitnessStore}
 return &SQLiteRemoteWitnessStore{db:db,witnessID:witnessID,controllerKey:append(ed25519.PublicKey(nil),controllerKey...)},nil
}

func(s *SQLiteRemoteWitnessStore)Provision(ctx context.Context,initial identityBackupAnchor)error{
 if s==nil||s.db==nil||ctx==nil||ctx.Err()!=nil||!initial.valid()||initial.revision!=1{return ErrWitnessStore}
 res,err:=s.db.ExecContext(ctx,`INSERT INTO remote_witness_anchor_v1(deployment_id,revision,commitment,state) VALUES(?,?,?,'STABLE') ON CONFLICT(deployment_id) DO NOTHING`,initial.deployment[:],int64(initial.revision),initial.commitment[:]);if err!=nil{return ErrWitnessStore}
 n,err:=res.RowsAffected();if err!=nil||n!=1{return ErrWitnessConflict};return nil
}

func(s *SQLiteRemoteWitnessStore)Read(ctx context.Context,deployment [32]byte)(identityAnchorRecord,error){
 if s==nil||s.db==nil||ctx==nil||ctx.Err()!=nil||deployment==([32]byte{}){return identityAnchorRecord{},ErrWitnessStore}
 var revision int64;var commitment []byte;var state string;var pr sql.NullInt64;var pc,po []byte
 err:=s.db.QueryRowContext(ctx,`SELECT revision,commitment,state,pending_revision,pending_commitment,pending_operation_id FROM remote_witness_anchor_v1 WHERE deployment_id=?`,deployment[:]).Scan(&revision,&commitment,&state,&pr,&pc,&po)
 if err!=nil||revision<=0||len(commitment)!=32{return identityAnchorRecord{},ErrWitnessStore}
 current:=identityBackupAnchor{deployment:deployment,revision:uint64(revision)};copy(current.commitment[:],commitment)
 if !current.valid(){return identityAnchorRecord{},ErrWitnessStore}
 if state=="STABLE"{if pr.Valid||len(pc)!=0||len(po)!=0{return identityAnchorRecord{},ErrWitnessStore};return identityAnchorRecord{current:current},nil}
 if state!="PENDING"||revision==maxIdentityStoreInt64||!pr.Valid||pr.Int64!=revision+1||len(pc)!=32||len(po)!=32{return identityAnchorRecord{},ErrWitnessStore}
 pending:=identityBackupAnchor{deployment:deployment,revision:uint64(pr.Int64)};copy(pending.commitment[:],pc)
 var operation [32]byte;copy(operation[:],po)
 if !pending.valid()||operation==([32]byte{}){return identityAnchorRecord{},ErrWitnessStore}
 return identityAnchorRecord{current:current,pending:pending},nil
}

// Each conditional UPDATE is a single SQLite atomic statement (the CAS linearization point).
func(s *SQLiteRemoteWitnessStore)Stage(ctx context.Context,old,next identityAnchorRecord,manifest identityBackupManifest,operationID [32]byte)error{
 if s==nil||s.db==nil||ctx==nil||ctx.Err()!=nil||operationID==([32]byte{})||next.pending.revision>uint64(maxIdentityStoreInt64)||!validAnchorStageTransition(old,next,manifest){return ErrWitnessStore}
 raw,err:=manifest.message();if err!=nil||!ed25519.Verify(s.controllerKey,raw,manifest.signature[:]){return ErrWitnessStore}
 res,err:=s.db.ExecContext(ctx,`UPDATE remote_witness_anchor_v1 SET state='PENDING',pending_revision=?,pending_commitment=?,pending_operation_id=? WHERE deployment_id=? AND revision=? AND commitment=? AND state='STABLE'`,int64(next.pending.revision),next.pending.commitment[:],operationID[:],old.current.deployment[:],int64(old.current.revision),old.current.commitment[:])
 if err!=nil{return ErrWitnessStore};n,err:=res.RowsAffected();if err!=nil||n!=1{return ErrWitnessConflict}
 got,err:=s.Read(ctx,old.current.deployment);if err!=nil||got!=next{return ErrWitnessStore};return nil
}

func(s *SQLiteRemoteWitnessStore)Finalize(ctx context.Context,pending,stable identityAnchorRecord,operationID [32]byte)error{
 if s==nil||s.db==nil||ctx==nil||ctx.Err()!=nil||operationID==([32]byte{})||stable.current.revision>uint64(maxIdentityStoreInt64)||!validAnchorFinalizeTransition(pending,stable){return ErrWitnessStore}
 res,err:=s.db.ExecContext(ctx,`UPDATE remote_witness_anchor_v1 SET revision=?,commitment=?,state='STABLE',pending_revision=NULL,pending_commitment=NULL,pending_operation_id=NULL,last_operation_id=? WHERE deployment_id=? AND revision=? AND commitment=? AND state='PENDING' AND pending_revision=? AND pending_commitment=? AND pending_operation_id=?`,int64(stable.current.revision),stable.current.commitment[:],operationID[:],pending.current.deployment[:],int64(pending.current.revision),pending.current.commitment[:],int64(pending.pending.revision),pending.pending.commitment[:],operationID[:])
 if err!=nil{return ErrWitnessStore};n,err:=res.RowsAffected();if err!=nil||n!=1{return ErrWitnessConflict}
 got,err:=s.Read(ctx,stable.current.deployment);if err!=nil||got!=stable{return ErrWitnessStore};return nil
}
