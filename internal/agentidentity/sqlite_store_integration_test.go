//go:build sqliteintegration && cgo

package agentidentity

import (
 "context"
 "crypto/tls"
 "database/sql"
 "errors"
 "net/url"
 "path/filepath"
 "runtime"
 "sync"
 "strings"
 "testing"
 "time"

 _ "github.com/mattn/go-sqlite3"
)

func openSQLiteIdentityIntegrationFixture(t *testing.T,path string)*sql.DB{
 t.Helper()
 p:=filepath.ToSlash(path)
 if runtime.GOOS=="windows"{p="/"+p}
 u:=url.URL{Scheme:"file",Path:p,RawQuery:"mode=rwc&_journal_mode=WAL&_synchronous=FULL&_busy_timeout=5000"}
 db,err:=sql.Open("sqlite3",u.String());if err!=nil{t.Fatal(err)}
 db.SetMaxOpenConns(4)
 t.Cleanup(func(){_ = db.Close()})
 ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second);defer cancel()
 if err=db.PingContext(ctx);err!=nil{t.Fatal(err)}
 var journal string;var syncMode,timeout int
 if db.QueryRowContext(ctx,"PRAGMA journal_mode").Scan(&journal)!=nil||journal!="wal"||
  db.QueryRowContext(ctx,"PRAGMA synchronous").Scan(&syncMode)!=nil||syncMode!=2||
  db.QueryRowContext(ctx,"PRAGMA busy_timeout").Scan(&timeout)!=nil||timeout!=5000{
  t.Fatal("SQLite identity fixture policy not verified")
 }
 return db
}

func TestSQLiteIdentityDurableSessionAndRevocation(t *testing.T){
 ctx,cancel:=context.WithTimeout(context.Background(),60*time.Second);defer cancel()
 path:=filepath.Join(t.TempDir(),"identity.db")
 db:=openSQLiteIdentityIntegrationFixture(t,path)
 store,err:=OpenSQLiteIdentityStore(ctx,db);if err!=nil{t.Fatal(err)}
 registry:=NewRegistry()
 pub,priv:=pairingKeys(t)
 binding,err:=store.RegisterApproved(ctx,registry,"agent-a","host-a",pub)
 if err!=nil{t.Fatal("durable enrollment",err)}
 now:=time.Now().UTC().Truncate(time.Second)
 authority,err:=newFixtureAuthority(now);if err!=nil{t.Fatal(err)}
 base,pin,err:=authority.serverTLS(now);if err!=nil{t.Fatal(err)}
 der,err:=authority.issueAgentLeaf(binding,pub,now);if err!=nil{t.Fatal(err)}
 client,err:=fixtureMutualClient(authority.root.Raw,pin,der,priv);if err!=nil{t.Fatal(err)}
 server,err:=fixtureMutualServer(authority,base,registry);if err!=nil{t.Fatal(err)}
 heartbeats:=newFixtureHeartbeatsWithStore(registry,store)
 mutualHandshake(t,server,client,true,func(conn *tls.Conn){
  session,err:=heartbeats.beginSession(conn);if err!=nil||session.generation!=1{t.Fatal("first durable generation",session,err)}
  if err=heartbeats.receiveSession(conn,session,1);err!=nil{t.Fatal("first durable heartbeat",err)}
 })
 if err=store.AcceptHeartbeat(ctx,binding,1,1);!errors.Is(err,ErrIdentityStoreDenied){t.Fatal("durable replay accepted",err)}
 if err=db.Close();err!=nil{t.Fatal(err)}

 // Simulate a Controller restart with a fresh Registry and SQLite pool.
 db2:=openSQLiteIdentityIntegrationFixture(t,path)
 store2,err:=OpenSQLiteIdentityStore(ctx,db2);if err!=nil{t.Fatal(err)}
 registry2:=NewRegistry()
 if err=store2.LoadRegistry(ctx,registry2);err!=nil{t.Fatal("restore registry",err)}
 restored,err:=registry2.ResolveVerifiedPeerKey(pub);if err!=nil||restored!=binding{t.Fatal("identity did not survive restart",restored,err)}
 server2,err:=fixtureMutualServer(authority,base,registry2);if err!=nil{t.Fatal(err)}
 heartbeats2:=newFixtureHeartbeatsWithStore(registry2,store2)
 mutualHandshake(t,server2,client,true,func(conn *tls.Conn){
  session,err:=heartbeats2.beginSession(conn);if err!=nil||session.generation!=2{t.Fatal("generation not fenced across restart",session,err)}
  if err=store2.AcceptHeartbeat(ctx,restored,1,2);!errors.Is(err,ErrIdentityStoreDenied){t.Fatal("pre-restart generation accepted",err)}
  if err=heartbeats2.receiveSession(conn,session,2);err!=nil{t.Fatal("post-restart heartbeat",err)}
  if err=store2.Revoke(ctx,registry2,"agent-a");err!=nil{t.Fatal("durable revoke",err)}
  if err=heartbeats2.receiveSession(conn,session,3);err!=errHeartbeat{t.Fatal("revoked live session accepted",err)}
 })
 if _,err=store2.BeginSession(ctx,restored);!errors.Is(err,ErrIdentityStoreDenied){t.Fatal("revoked identity opened new session",err)}
 if err=db2.Close();err!=nil{t.Fatal(err)}

 db3:=openSQLiteIdentityIntegrationFixture(t,path)
 store3,err:=OpenSQLiteIdentityStore(ctx,db3);if err!=nil{t.Fatal(err)}
 registry3:=NewRegistry()
 if err=store3.LoadRegistry(ctx,registry3);err!=nil{t.Fatal("restore revoked registry",err)}
 if !registry3.byAgent["agent-a"].Revoked{t.Fatal("revocation tombstone lost")}
 if _,err=registry3.ResolveVerifiedPeerKey(pub);!errors.Is(err,ErrIdentity){t.Fatal("revoked key restored as trusted",err)}
 if _,err=store3.BeginSession(ctx,restored);!errors.Is(err,ErrIdentityStoreDenied){t.Fatal("revoked session survived restart",err)}
 server3,err:=fixtureMutualServer(authority,base,registry3);if err!=nil{t.Fatal(err)}
 mutualHandshake(t,server3,client,false,nil)
}

func TestSQLiteIdentityConcurrentFencing(t *testing.T){
 ctx,cancel:=context.WithTimeout(context.Background(),60*time.Second);defer cancel()
 db:=openSQLiteIdentityIntegrationFixture(t,filepath.Join(t.TempDir(),"concurrent.db"))
 store,err:=OpenSQLiteIdentityStore(ctx,db);if err!=nil{t.Fatal(err)}
 registry:=NewRegistry()
 pub,_:=pairingKeys(t)
 binding,err:=store.RegisterApproved(ctx,registry,"agent-a","host-a",pub);if err!=nil{t.Fatal(err)}
 const workers=12
 generations:=make(chan uint64,workers);failures:=make(chan error,workers)
 var wg sync.WaitGroup
 for i:=0;i<workers;i++{wg.Add(1);go func(){defer wg.Done();g,e:=store.BeginSession(ctx,binding);if e!=nil{failures<-e;return};generations<-g}()}
 wg.Wait();close(generations);close(failures)
 for err:=range failures{t.Fatal("concurrent generation",err)}
 seen:=make(map[uint64]bool)
 for g:=range generations{if seen[g]{t.Fatal("duplicate generation",g)};seen[g]=true}
 if len(seen)!=workers{t.Fatal("lost session generations",len(seen))}
 const writers=8
 results:=make(chan error,writers);wg=sync.WaitGroup{}
 for i:=0;i<writers;i++{wg.Add(1);go func(){defer wg.Done();results<-store.AcceptHeartbeat(ctx,binding,workers,1)}()}
 wg.Wait();close(results)
 accepted:=0
 for err:=range results{if err==nil{accepted++}else if !errors.Is(err,ErrIdentityStoreDenied){t.Fatal("unexpected heartbeat error",err)}}
 if accepted!=1{t.Fatal("same sequence had multiple winners",accepted)}
}

func TestSQLiteIdentityRejectsCorruptState(t *testing.T){
 ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second);defer cancel()
 t.Run("unknown schema version",func(t *testing.T){
  db:=openSQLiteIdentityIntegrationFixture(t,filepath.Join(t.TempDir(),"version.db"))
  if _,err:=db.ExecContext(ctx,`CREATE TABLE agent_identity_meta_v1(singleton INTEGER PRIMARY KEY,schema_version INTEGER NOT NULL)`);err!=nil{t.Fatal(err)}
  if _,err:=db.ExecContext(ctx,`INSERT INTO agent_identity_meta_v1(singleton,schema_version) VALUES(1,99)`);err!=nil{t.Fatal(err)}
  if _,err:=OpenSQLiteIdentityStore(ctx,db);!errors.Is(err,ErrIdentityStore){t.Fatal("unknown schema accepted",err)}
  var version int
  if err:=db.QueryRowContext(ctx,`SELECT schema_version FROM agent_identity_meta_v1 WHERE singleton=1`).Scan(&version);err!=nil||version!=99{t.Fatal("schema version was modified",err)}
 })
 t.Run("invalid fingerprint",func(t *testing.T){
  db:=openSQLiteIdentityIntegrationFixture(t,filepath.Join(t.TempDir(),"corrupt.db"))
  store,err:=OpenSQLiteIdentityStore(ctx,db);if err!=nil{t.Fatal(err)}
  registry:=NewRegistry();pub,_:=pairingKeys(t)
  if _,err=store.RegisterApproved(ctx,registry,"agent-a","host-a",pub);err!=nil{t.Fatal(err)}
  if _,err=db.ExecContext(ctx,`UPDATE agent_identity_v1 SET key_fingerprint=? WHERE agent_id='agent-a'`,strings.Repeat("z",64));err!=nil{t.Fatal(err)}
  restored:=NewRegistry()
  if err=store.LoadRegistry(ctx,restored);!errors.Is(err,ErrIdentityStore){t.Fatal("corrupt identity accepted",err)}
  if len(restored.byAgent)!=0||len(restored.byKey)!=0{t.Fatal("partial registry published")}
 })
}

func TestSQLiteIdentityDurablePairingLifecycle(t *testing.T){
 ctx,cancel:=context.WithTimeout(context.Background(),60*time.Second);defer cancel()
 path:=filepath.Join(t.TempDir(),"pairing.db")
 db:=openSQLiteIdentityIntegrationFixture(t,path)
 store,err:=OpenSQLiteIdentityStore(ctx,db);if err!=nil{t.Fatal(err)}
 registry:=NewRegistry()
 now:=time.Now().UTC().Truncate(time.Second)
 authority,err:=newFixtureAuthority(now);if err!=nil{t.Fatal(err)}
 server,pin,err:=authority.serverTLS(now);if err!=nil{t.Fatal(err)}
 pairing,err:=NewDurablePairing(registry,pin,store);if err!=nil{t.Fatal(err)}
 enrollment,err:=newFixtureEnrollment(authority,pairing,server.Certificates[0].Certificate[0]);if err!=nil{t.Fatal(err)}
 pubA,privA:=pairingKeys(t)
 inviteA,err:=pairing.IssueApproved("agent-a","host-a",pubA);if err!=nil{t.Fatal(err)}
 proofA:=pairingSign(t,inviteA,privA)
 certA,err:=enrollment.redeemClientCertificate(inviteA.Token,pubA,proofA);if err!=nil{t.Fatal("durable pairing redemption",err)}
 if _,err=pairing.Redeem(inviteA.Token,pubA,proofA);err!=ErrPairing{t.Fatal("redeemed invitation replayed",err)}

 // An invitation not redeemed before restart is intentionally lost; raw
 // tokens and token digests are not persisted in the identity database.
 pubC,privC:=pairingKeys(t)
 inviteC,err:=pairing.IssueApproved("agent-c","host-a",pubC);if err!=nil{t.Fatal(err)}
 proofC:=pairingSign(t,inviteC,privC)
 if err=db.Close();err!=nil{t.Fatal(err)}

 db2:=openSQLiteIdentityIntegrationFixture(t,path)
 store2,err:=OpenSQLiteIdentityStore(ctx,db2);if err!=nil{t.Fatal(err)}
 registry2:=NewRegistry()
 if err=store2.LoadRegistry(ctx,registry2);err!=nil{t.Fatal(err)}
 pairing2,err:=NewDurablePairing(registry2,pin,store2);if err!=nil{t.Fatal(err)}
 if _,err=pairing2.Redeem(inviteC.Token,pubC,proofC);err!=ErrPairing{t.Fatal("pre-restart invitation survived",err)}
 if _,err=registry2.ResolveVerifiedPeerKey(pubC);!errors.Is(err,ErrIdentity){t.Fatal("unredeemed invitation enrolled agent")}

 clientA,err:=fixtureMutualClient(authority.root.Raw,pin,certA,privA);if err!=nil{t.Fatal(err)}
 server2,err:=fixtureMutualServer(authority,server,registry2);if err!=nil{t.Fatal(err)}
 mutualHandshake(t,server2,clientA,true,nil)

 // A certificate issuance failure after durable enrollment must leave a
 // durable revoked tombstone, not an active identity with no certificate.
 nowB:=time.Now().UTC().Truncate(time.Second)
 authorityB,err:=newFixtureAuthority(nowB);if err!=nil{t.Fatal(err)}
 serverB,pinB,err:=authorityB.serverTLS(nowB);if err!=nil{t.Fatal(err)}
 pairingB,err:=NewDurablePairing(registry2,pinB,store2);if err!=nil{t.Fatal(err)}
 enrollmentB,err:=newFixtureEnrollment(authorityB,pairingB,serverB.Certificates[0].Certificate[0]);if err!=nil{t.Fatal(err)}
 pubB,privB:=pairingKeys(t)
 inviteB,err:=pairingB.IssueApproved("agent-b","host-a",pubB);if err!=nil{t.Fatal(err)}
 authorityB.root.NotAfter=nowB.Add(-time.Second)
 if der,err:=enrollmentB.redeemClientCertificate(inviteB.Token,pubB,pairingSign(t,inviteB,privB));err!=ErrPairing||der!=nil{t.Fatal("failed issuance was not denied",err)}
 if !registry2.byAgent["agent-b"].Revoked{t.Fatal("failed issuance did not revoke in memory")}
 if err=db2.Close();err!=nil{t.Fatal(err)}

 db3:=openSQLiteIdentityIntegrationFixture(t,path)
 store3,err:=OpenSQLiteIdentityStore(ctx,db3);if err!=nil{t.Fatal(err)}
 registry3:=NewRegistry()
 if err=store3.LoadRegistry(ctx,registry3);err!=nil{t.Fatal(err)}
 if b,err:=registry3.ResolveVerifiedPeerKey(pubA);err!=nil||b.AgentID!="agent-a"{t.Fatal("valid identity lost",err)}
 if _,err:=registry3.ResolveVerifiedPeerKey(pubB);!errors.Is(err,ErrIdentity){t.Fatal("failed certificate identity resurrected",err)}
 if !registry3.byAgent["agent-b"].Revoked{t.Fatal("durable issuance-failure tombstone missing")}
}
