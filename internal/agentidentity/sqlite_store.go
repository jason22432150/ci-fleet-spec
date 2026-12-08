package agentidentity

import (
 "context"
 "crypto/ed25519"
 "database/sql"
 "encoding/hex"
 "errors"
)

var ErrIdentityStore=errors.New("agent identity storage unavailable")
var ErrIdentityStoreDenied=errors.New("agent identity storage authorization denied")

const maxIdentityStoreRecords=4096
const maxIdentityStoreInt64 int64=1<<63-1

// SQLiteIdentitySchema is additive and versioned. It stores identity
// metadata, public-key fingerprints, revocation tombstones and fencing
// counters only. Private keys, certificates and pairing tokens are excluded.
const SQLiteIdentitySchema = `CREATE TABLE IF NOT EXISTS agent_identity_meta_v1 (
 singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
 schema_version INTEGER NOT NULL CHECK(schema_version = 1)
);
CREATE TABLE IF NOT EXISTS agent_identity_v1 (
 agent_id TEXT PRIMARY KEY NOT NULL CHECK(length(agent_id) BETWEEN 1 AND 64),
 host_id TEXT NOT NULL CHECK(length(host_id) BETWEEN 1 AND 64),
 key_fingerprint TEXT NOT NULL UNIQUE CHECK(length(key_fingerprint) = 64),
 revoked INTEGER NOT NULL CHECK(revoked IN (0,1)),
 revision INTEGER NOT NULL CHECK(revision > 0)
);
CREATE TABLE IF NOT EXISTS agent_session_v1 (
 agent_id TEXT PRIMARY KEY NOT NULL CHECK(length(agent_id) BETWEEN 1 AND 64),
 generation INTEGER NOT NULL CHECK(generation >= 0),
 last_sequence INTEGER NOT NULL CHECK(last_sequence >= 0)
);`

// SQLiteIdentityStore borrows a caller-owned database/sql pool. The caller
// owns secure database creation, WAL/FULL configuration, file permissions,
// single-controller ownership and backup/recovery policy. Do not copy it.
type SQLiteIdentityStore struct { db *sql.DB }

func OpenSQLiteIdentityStore(ctx context.Context,db *sql.DB)(*SQLiteIdentityStore,error){
 if ctx==nil||db==nil||ctx.Err()!=nil{return nil,ErrIdentityStore}
 tx,err:=db.BeginTx(ctx,nil);if err!=nil{return nil,ErrIdentityStore}
 fail:=func()(*SQLiteIdentityStore,error){_ = tx.Rollback();return nil,ErrIdentityStore}
 for _,statement:=range []string{
  `CREATE TABLE IF NOT EXISTS agent_identity_meta_v1 (singleton INTEGER PRIMARY KEY CHECK(singleton = 1), schema_version INTEGER NOT NULL CHECK(schema_version = 1))`,
  `CREATE TABLE IF NOT EXISTS agent_identity_v1 (agent_id TEXT PRIMARY KEY NOT NULL CHECK(length(agent_id) BETWEEN 1 AND 64), host_id TEXT NOT NULL CHECK(length(host_id) BETWEEN 1 AND 64), key_fingerprint TEXT NOT NULL UNIQUE CHECK(length(key_fingerprint) = 64), revoked INTEGER NOT NULL CHECK(revoked IN (0,1)), revision INTEGER NOT NULL CHECK(revision > 0))`,
  `CREATE TABLE IF NOT EXISTS agent_session_v1 (agent_id TEXT PRIMARY KEY NOT NULL CHECK(length(agent_id) BETWEEN 1 AND 64), generation INTEGER NOT NULL CHECK(generation >= 0), last_sequence INTEGER NOT NULL CHECK(last_sequence >= 0))`,
 }{
  if _,err=tx.ExecContext(ctx,statement);err!=nil{return fail()}
 }
 if _,err=tx.ExecContext(ctx,`INSERT INTO agent_identity_meta_v1(singleton,schema_version) VALUES(1,1) ON CONFLICT(singleton) DO NOTHING`);err!=nil{return fail()}
 var version int
 if err=tx.QueryRowContext(ctx,`SELECT schema_version FROM agent_identity_meta_v1 WHERE singleton=1`).Scan(&version);err!=nil||version!=1{return fail()}
 for _,query:=range []string{
  `SELECT agent_id,host_id,key_fingerprint,revoked,revision FROM agent_identity_v1 LIMIT 0`,
  `SELECT agent_id,generation,last_sequence FROM agent_session_v1 LIMIT 0`,
 }{
  rows,e:=tx.QueryContext(ctx,query);if e!=nil{return fail()};if e=rows.Close();e!=nil{return fail()}
 }
 if err=tx.Commit();err!=nil{return nil,ErrIdentityStore}
 return &SQLiteIdentityStore{db:db},nil
}

func validStoredFingerprint(value string)bool{
 raw,err:=hex.DecodeString(value)
 return err==nil&&len(raw)==32&&hex.EncodeToString(raw)==value
}

func validStoredBinding(b Binding)bool{
 return validID(b.AgentID)&&validID(b.HostID)&&validStoredFingerprint(b.KeyFingerprint)
}

func(s *SQLiteIdentityStore)RegisterApproved(ctx context.Context,r *Registry,agentID,hostID string,key ed25519.PublicKey)(Binding,error){
 if s==nil||s.db==nil||ctx==nil||ctx.Err()!=nil||r==nil||!validID(agentID)||!validID(hostID){return Binding{},ErrIdentityStoreDenied}
 fp,err:=fingerprint(key);if err!=nil{return Binding{},ErrIdentityStoreDenied}
 r.mu.Lock();defer r.mu.Unlock()
 if r.byAgent==nil||r.byKey==nil||len(r.byAgent)>=maxIdentityStoreRecords{return Binding{},ErrIdentityStoreDenied}
 if _,ok:=r.byAgent[agentID];ok{return Binding{},ErrIdentityStoreDenied}
 if _,ok:=r.byKey[fp];ok{return Binding{},ErrIdentityStoreDenied}
 tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return Binding{},ErrIdentityStore}
 var count,sessions int
 if err=tx.QueryRowContext(ctx,`SELECT count(*) FROM agent_identity_v1`).Scan(&count);err!=nil{_ = tx.Rollback();return Binding{},ErrIdentityStore}
 if err=tx.QueryRowContext(ctx,`SELECT count(*) FROM agent_session_v1`).Scan(&sessions);err!=nil{_ = tx.Rollback();return Binding{},ErrIdentityStore}
 if count!=len(r.byAgent)||sessions!=count||count>=maxIdentityStoreRecords{_ = tx.Rollback();return Binding{},ErrIdentityStoreDenied}
 if _,err=tx.ExecContext(ctx,`INSERT INTO agent_identity_v1(agent_id,host_id,key_fingerprint,revoked,revision) VALUES(?,?,?,0,1)`,agentID,hostID,fp);err!=nil{_ = tx.Rollback();return Binding{},ErrIdentityStore}
 if _,err=tx.ExecContext(ctx,`INSERT INTO agent_session_v1(agent_id,generation,last_sequence) VALUES(?,0,0)`,agentID);err!=nil{_ = tx.Rollback();return Binding{},ErrIdentityStore}
 if err=tx.Commit();err!=nil{return Binding{},ErrIdentityStore}
 b:=Binding{AgentID:agentID,HostID:hostID,KeyFingerprint:fp}
 r.byAgent[agentID]=b;r.byKey[fp]=agentID
 return b,nil
}

// Revoke commits the durable tombstone and advances the durable session
// generation before updating the in-memory registry. Repeated revocation is
// idempotent. Any ambiguous storage error must halt authorization until the
// database is independently re-opened and verified.
func(s *SQLiteIdentityStore)Revoke(ctx context.Context,r *Registry,agentID string)error{
 if s==nil||s.db==nil||ctx==nil||ctx.Err()!=nil||r==nil||!validID(agentID){return ErrIdentityStoreDenied}
 r.mu.Lock();defer r.mu.Unlock()
 b,ok:=r.byAgent[agentID];if !ok||!validStoredBinding(b){return ErrIdentityStoreDenied}
 tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return ErrIdentityStore}
 var host,fp string;var revoked int;var revision int64
 if err=tx.QueryRowContext(ctx,`SELECT host_id,key_fingerprint,revoked,revision FROM agent_identity_v1 WHERE agent_id=?`,agentID).Scan(&host,&fp,&revoked,&revision);err!=nil{_ = tx.Rollback();return ErrIdentityStore}
 if host!=b.HostID||fp!=b.KeyFingerprint||revision<=0{_ = tx.Rollback();return ErrIdentityStoreDenied}
 if revoked==1{
  if err=tx.Commit();err!=nil{return ErrIdentityStore}
  b.Revoked=true;r.byAgent[agentID]=b
  return nil
 }
 if revoked!=0||revision>=maxIdentityStoreInt64{_ = tx.Rollback();return ErrIdentityStoreDenied}
 res,err:=tx.ExecContext(ctx,`UPDATE agent_identity_v1 SET revoked=1,revision=revision+1 WHERE agent_id=? AND host_id=? AND key_fingerprint=? AND revoked=0 AND revision=?`,agentID,b.HostID,b.KeyFingerprint,revision)
 if err!=nil{_ = tx.Rollback();return ErrIdentityStore}
 n,err:=res.RowsAffected();if err!=nil||n!=1{_ = tx.Rollback();return ErrIdentityStoreDenied}
 res,err=tx.ExecContext(ctx,`UPDATE agent_session_v1 SET generation=CASE WHEN generation<? THEN generation+1 ELSE generation END WHERE agent_id=? AND generation>=0 AND last_sequence>=0`,maxIdentityStoreInt64,agentID)
 if err!=nil{_ = tx.Rollback();return ErrIdentityStore}
 n,err=res.RowsAffected();if err!=nil||n!=1{_ = tx.Rollback();return ErrIdentityStoreDenied}
 if err=tx.Commit();err!=nil{return ErrIdentityStore}
 b.Revoked=true;r.byAgent[agentID]=b
 return nil
}

// LoadRegistry restores all identities, including revoked tombstones, into an
// empty controller registry. It validates every row and all session records
// before publishing any in-memory state. Invalid or oversized data never
// produces a partially trusted registry.
func(s *SQLiteIdentityStore)LoadRegistry(ctx context.Context,r *Registry)error{
 if s==nil||s.db==nil||ctx==nil||ctx.Err()!=nil||r==nil{return ErrIdentityStore}
 tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return ErrIdentityStore}
 rows,err:=tx.QueryContext(ctx,`SELECT i.agent_id,i.host_id,i.key_fingerprint,i.revoked,i.revision,s.generation,s.last_sequence FROM agent_identity_v1 i LEFT JOIN agent_session_v1 s ON s.agent_id=i.agent_id ORDER BY i.agent_id`)
 if err!=nil{_ = tx.Rollback();return ErrIdentityStore}
 byAgent:=make(map[string]Binding)
 byKey:=make(map[string]string)
 for rows.Next(){
  var id,host,fp string;var revoked int;var revision,generation,lastSequence sql.NullInt64
  if err=rows.Scan(&id,&host,&fp,&revoked,&revision,&generation,&lastSequence);err!=nil{_ = rows.Close();_ = tx.Rollback();return ErrIdentityStore}
  if len(byAgent)>=maxIdentityStoreRecords||!validID(id)||!validID(host)||!validStoredFingerprint(fp)||
   (revoked!=0&&revoked!=1)||!revision.Valid||revision.Int64<=0||
   !generation.Valid||generation.Int64<0||!lastSequence.Valid||lastSequence.Int64<0{
   _ = rows.Close();_ = tx.Rollback();return ErrIdentityStore
  }
  if _,exists:=byAgent[id];exists{_ = rows.Close();_ = tx.Rollback();return ErrIdentityStore}
  if _,exists:=byKey[fp];exists{_ = rows.Close();_ = tx.Rollback();return ErrIdentityStore}
  b:=Binding{AgentID:id,HostID:host,KeyFingerprint:fp,Revoked:revoked==1}
  byAgent[id]=b;byKey[fp]=id
 }
 if err=rows.Err();err!=nil{_ = rows.Close();_ = tx.Rollback();return ErrIdentityStore}
 if err=rows.Close();err!=nil{_ = tx.Rollback();return ErrIdentityStore}
 var sessionCount,orphanCount int
 if err=tx.QueryRowContext(ctx,`SELECT count(*) FROM agent_session_v1`).Scan(&sessionCount);err!=nil{_ = tx.Rollback();return ErrIdentityStore}
 if err=tx.QueryRowContext(ctx,`SELECT count(*) FROM agent_session_v1 s LEFT JOIN agent_identity_v1 i ON i.agent_id=s.agent_id WHERE i.agent_id IS NULL`).Scan(&orphanCount);err!=nil{_ = tx.Rollback();return ErrIdentityStore}
 if sessionCount!=len(byAgent)||orphanCount!=0{_ = tx.Rollback();return ErrIdentityStore}
 if err=tx.Commit();err!=nil{return ErrIdentityStore}
 r.mu.Lock();defer r.mu.Unlock()
 if r.byAgent==nil||r.byKey==nil||len(r.byAgent)!=0||len(r.byKey)!=0{return ErrIdentityStoreDenied}
 r.byAgent=byAgent;r.byKey=byKey
 return nil
}

// BeginSession atomically advances the durable fencing generation. A new
// Controller process must call this after every fresh mutual-TLS handshake.
func(s *SQLiteIdentityStore)BeginSession(ctx context.Context,b Binding)(uint64,error){
 if s==nil||s.db==nil||ctx==nil||ctx.Err()!=nil||!validStoredBinding(b)||b.Revoked{return 0,ErrIdentityStoreDenied}
 tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return 0,ErrIdentityStore}
 res,err:=tx.ExecContext(ctx,`UPDATE agent_session_v1 SET generation=generation+1 WHERE agent_id=? AND generation>=0 AND last_sequence>=0 AND generation<? AND EXISTS (SELECT 1 FROM agent_identity_v1 i WHERE i.agent_id=agent_session_v1.agent_id AND i.host_id=? AND i.key_fingerprint=? AND i.revoked=0)`,b.AgentID,maxIdentityStoreInt64,b.HostID,b.KeyFingerprint)
 if err!=nil{_ = tx.Rollback();return 0,ErrIdentityStore}
 n,err:=res.RowsAffected();if err!=nil||n!=1{_ = tx.Rollback();return 0,ErrIdentityStoreDenied}
 var generation int64
 if err=tx.QueryRowContext(ctx,`SELECT generation FROM agent_session_v1 WHERE agent_id=?`,b.AgentID).Scan(&generation);err!=nil||generation<=0{_ = tx.Rollback();return 0,ErrIdentityStore}
 if err=tx.Commit();err!=nil{return 0,ErrIdentityStore}
 return uint64(generation),nil
}

// AcceptHeartbeat durably enforces the current session generation and a
// strictly increasing sequence. Replayed or superseded messages are denied.
func(s *SQLiteIdentityStore)AcceptHeartbeat(ctx context.Context,b Binding,generation,sequence uint64)error{
 if s==nil||s.db==nil||ctx==nil||ctx.Err()!=nil||!validStoredBinding(b)||b.Revoked||
  generation==0||generation>uint64(maxIdentityStoreInt64)||sequence==0||sequence>uint64(maxIdentityStoreInt64){return ErrIdentityStoreDenied}
 tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return ErrIdentityStore}
 res,err:=tx.ExecContext(ctx,`UPDATE agent_session_v1 SET last_sequence=? WHERE agent_id=? AND generation=? AND last_sequence>=0 AND last_sequence<? AND EXISTS (SELECT 1 FROM agent_identity_v1 i WHERE i.agent_id=agent_session_v1.agent_id AND i.host_id=? AND i.key_fingerprint=? AND i.revoked=0)`,int64(sequence),b.AgentID,int64(generation),int64(sequence),b.HostID,b.KeyFingerprint)
 if err!=nil{_ = tx.Rollback();return ErrIdentityStore}
 n,err:=res.RowsAffected();if err!=nil||n!=1{_ = tx.Rollback();return ErrIdentityStoreDenied}
 if err=tx.Commit();err!=nil{return ErrIdentityStore}
 return nil
}
