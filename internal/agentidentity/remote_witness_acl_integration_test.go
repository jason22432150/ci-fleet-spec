//go:build sqliteintegration && cgo

package agentidentity

import (
 "context"
 "crypto/ed25519"
 "crypto/sha256"
 "database/sql"
 "errors"
 "path/filepath"
 "sync"
 "testing"
 "time"
)

func witnessACLFixture(t *testing.T,path string)(*SQLiteRemoteWitnessStore,*sql.DB,context.Context,[32]byte,[32]byte,ed25519.PublicKey,ed25519.PrivateKey){
 t.Helper()
 ctx:=context.Background()
 db:=openSQLiteIdentityIntegrationFixture(t,path)
 adminPub,adminPriv:=pairingKeys(t)
 wid:=sha256.Sum256([]byte("acl-witness"));dep:=sha256.Sum256([]byte("acl-deployment"))
 store,err:=InitSQLiteRemoteWitnessStore(ctx,db,wid,adminPub);if err!=nil{t.Fatal(err)}
 initial:=identityBackupAnchor{deployment:dep,revision:1,commitment:sha256.Sum256([]byte("acl-initial"))}
 if err=store.Provision(ctx,initial);err!=nil{t.Fatal(err)}
 return store,db,ctx,wid,dep,adminPub,adminPriv
}

func makeWitnessACLRequest(t *testing.T,wid,dep,controllerID,certHash [32]byte,signing ed25519.PublicKey,action witnessControllerACLAction,expected uint64,op [32]byte,permissions uint32,admin ed25519.PrivateKey)witnessControllerACLProof{
 t.Helper()
 var key [ed25519.PublicKeySize]byte;copy(key[:],signing)
 uri,err:=witnessControllerURI("witness.fixture.invalid",dep,controllerID);if err!=nil{t.Fatal(err)}
  r:=witnessControllerACLRequest{action:action,witnessID:wid,deploymentID:dep,controllerID:controllerID,controllerURI:uri,certificateSHA256:certHash,signingKey:key,permissions:permissions,expectedRevision:expected,operationID:op}
 p,err:=signWitnessControllerACL(r,admin);if err!=nil{t.Fatal(err)}
 return p
}

func TestSQLiteIdentityRemoteWitnessControllerAuthorizationLifecycle(t *testing.T){
 ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second);defer cancel()
 path:=filepath.Join(t.TempDir(),"witness-acl.db")
 store,db,_,wid,dep,adminPub,adminPriv:=witnessACLFixture(t,path)
 controllerPub,controllerPriv:=pairingKeys(t);otherPub,_:=pairingKeys(t)
 if controllerPub.Equal(adminPub){t.Fatal("online and administrative keys must be independent")}
 id:=sha256.Sum256([]byte("controller-one"));cert:=sha256.Sum256([]byte("controller-one-cert"))
 perms:=witnessControllerPermissionRead|witnessControllerPermissionPrepare|witnessControllerPermissionFinalize
 register:=makeWitnessACLRequest(t,wid,dep,id,cert,controllerPub,witnessControllerRegister,0,sha256.Sum256([]byte("acl-register-one")),perms,adminPriv)
 if err:=store.ApplyControllerAuthorization(ctx,register);err!=nil{t.Fatal("register",err)}
 got,err:=store.ReadControllerAuthorization(ctx,dep,id)
 if err!=nil||got.state!="ACTIVE"||got.controllerURI!=register.request.controllerURI||got.revision!=1||got.aclRevision!=1||got.certificateSHA256!=cert||!ed25519.PublicKey(got.signingKey[:]).Equal(controllerPub)||got.permissions!=perms{t.Fatal("register readback",got,err)}
 if err=store.ApplyControllerAuthorization(ctx,register);!errors.Is(err,ErrWitnessConflict){t.Fatal("replay register accepted",err)}
 bad:=register;bad.signature[0]^=1
 if err=store.ApplyControllerAuthorization(ctx,bad);!errors.Is(err,ErrWitnessStore){t.Fatal("bad admin signature accepted",err)}
 wrong:=register;wrong.request.witnessID=sha256.Sum256([]byte("other-witness"))
 if err=store.ApplyControllerAuthorization(ctx,wrong);!errors.Is(err,ErrWitnessStore){t.Fatal("wrong witness accepted",err)}
 if _,err=signWitnessControllerACL(register.request,controllerPriv);err==nil{t.Fatal("online signing key accepted as admin key")}
 id2:=sha256.Sum256([]byte("controller-two"))
 second:=makeWitnessACLRequest(t,wid,dep,id2,sha256.Sum256([]byte("controller-two-cert")),otherPub,witnessControllerRegister,1,sha256.Sum256([]byte("acl-register-two")),witnessControllerPermissionRead,adminPriv)
 if err=store.ApplyControllerAuthorization(ctx,second);err!=nil{t.Fatal("register second",err)}
 revoke:=makeWitnessACLRequest(t,wid,dep,id,cert,controllerPub,witnessControllerRevoke,2,sha256.Sum256([]byte("acl-revoke-one")),perms,adminPriv)
 if err=store.ApplyControllerAuthorization(ctx,revoke);err!=nil{t.Fatal("revoke",err)}
 got,err=store.ReadControllerAuthorization(ctx,dep,id)
 if err!=nil||got.state!="REVOKED"||got.controllerURI!=revoke.request.controllerURI||got.revision!=3||got.aclRevision!=3{t.Fatal("revoke readback",got,err)}
 got,err=store.ReadControllerAuthorization(ctx,dep,id2)
 if err!=nil||got.state!="ACTIVE"||got.revision!=2||got.aclRevision!=3{t.Fatal("other peer changed",got,err)}
 if err=store.ApplyControllerAuthorization(ctx,revoke);!errors.Is(err,ErrWitnessConflict){t.Fatal("revoke replay accepted",err)}
 reEnroll:=makeWitnessACLRequest(t,wid,dep,id,cert,controllerPub,witnessControllerRegister,3,sha256.Sum256([]byte("acl-reenroll")),perms,adminPriv)
 if err=store.ApplyControllerAuthorization(ctx,reEnroll);!errors.Is(err,ErrWitnessConflict){t.Fatal("revoked identity reactivated",err)}
 if err=db.Close();err!=nil{t.Fatal(err)}
 db=openSQLiteIdentityIntegrationFixture(t,path)
 reopened,err:=OpenSQLiteRemoteWitnessStore(ctx,db,wid,adminPub);if err!=nil{t.Fatal("reopen",err)}
 got,err=reopened.ReadControllerAuthorization(ctx,dep,id)
 if err!=nil||got.state!="REVOKED"||got.aclRevision!=3{t.Fatal("revocation lost after restart",got,err)}
 got,err=reopened.ReadControllerAuthorization(ctx,dep,id2)
 if err!=nil||got.state!="ACTIVE"||got.aclRevision!=3{t.Fatal("active peer lost after restart",got,err)}
 if _,err=reopened.ReadControllerAuthorization(ctx,sha256.Sum256([]byte("other-deployment")),id);!errors.Is(err,ErrWitnessStore){t.Fatal("cross-deployment lookup accepted",err)}
 if err=reopened.ApplyControllerAuthorization(ctx,revoke);!errors.Is(err,ErrWitnessConflict){t.Fatal("old operation replay accepted after restart",err)}
}

func TestSQLiteIdentityRemoteWitnessControllerAuthorizationRejectsInvalidRequests(t *testing.T){
 store,_,ctx,wid,dep,_,admin:=witnessACLFixture(t,filepath.Join(t.TempDir(),"invalid.db"))
 pub,_:=pairingKeys(t);id:=sha256.Sum256([]byte("controller"))
 for _,tc:=range []struct{name string;mutate func(*witnessControllerACLRequest)}{
  {"zero certificate",func(r *witnessControllerACLRequest){r.certificateSHA256=[32]byte{}}},
  {"zero signing key",func(r *witnessControllerACLRequest){r.signingKey=[32]byte{}}},
  {"unknown permission",func(r *witnessControllerACLRequest){r.permissions=8}},
  {"zero permission",func(r *witnessControllerACLRequest){r.permissions=0}},
  {"zero operation",func(r *witnessControllerACLRequest){r.operationID=[32]byte{}}},
  {"zero controller",func(r *witnessControllerACLRequest){r.controllerID=[32]byte{}}},
  {"wrong witness",func(r *witnessControllerACLRequest){r.witnessID=sha256.Sum256([]byte("wrong"))}},
  {"revision overflow",func(r *witnessControllerACLRequest){r.expectedRevision=uint64(maxIdentityStoreInt64)}},
 }{
  t.Run(tc.name,func(t *testing.T){
   var key [32]byte;copy(key[:],pub)
   r:=witnessControllerACLRequest{action:witnessControllerRegister,witnessID:wid,deploymentID:dep,controllerID:id,certificateSHA256:sha256.Sum256([]byte("cert")),signingKey:key,permissions:witnessControllerPermissionRead,operationID:sha256.Sum256([]byte("op"))}
   tc.mutate(&r)
   proof,err:=signWitnessControllerACL(r,admin)
   if err==nil{err=store.ApplyControllerAuthorization(context.Background(),proof)}
   if err==nil{t.Fatal("invalid request accepted")}
  })
 }
 dep2:=sha256.Sum256([]byte("unprovisioned"))
 proof:=makeWitnessACLRequest(t,wid,dep2,id,sha256.Sum256([]byte("cert")),pub,witnessControllerRegister,0,sha256.Sum256([]byte("unprovisioned-op")),witnessControllerPermissionRead,admin)
 if err:=store.ApplyControllerAuthorization(ctx,proof);!errors.Is(err,ErrWitnessStore){t.Fatal("ACL without anchor accepted",err)}
}

func TestSQLiteIdentityRemoteWitnessControllerAuthorizationCAS(t *testing.T){
 ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second);defer cancel()
 store,db,_,wid,dep,_,admin:=witnessACLFixture(t,filepath.Join(t.TempDir(),"cas.db"))
 db.SetMaxOpenConns(1)
 firstPub,_:=pairingKeys(t)
 first:=makeWitnessACLRequest(t,wid,dep,sha256.Sum256([]byte("first")),sha256.Sum256([]byte("first-cert")),firstPub,witnessControllerRegister,0,sha256.Sum256([]byte("first-op")),witnessControllerPermissionRead,admin)
 if err:=store.ApplyControllerAuthorization(ctx,first);err!=nil{t.Fatal(err)}
 const workers=8
 proofs:=make([]witnessControllerACLProof,workers)
 for i:=0;i<workers;i++{
  pub,_:=pairingKeys(t)
  proofs[i]=makeWitnessACLRequest(t,wid,dep,sha256.Sum256([]byte{byte(i+1)}),sha256.Sum256([]byte{byte(i+20)}),pub,witnessControllerRegister,1,sha256.Sum256([]byte{byte(i+40)}),witnessControllerPermissionRead,admin)
 }
 var wg sync.WaitGroup
 results:=make(chan error,workers)
 for i:=0;i<workers;i++{
  wg.Add(1)
  go func(i int){defer wg.Done();results<-store.ApplyControllerAuthorization(ctx,proofs[i])}(i)
 }
 wg.Wait();close(results)
 wins:=0
 for err:=range results{if err==nil{wins++}else if !errors.Is(err,ErrWitnessConflict)&&!errors.Is(err,ErrWitnessStore){t.Fatal("unexpected CAS error",err)}}
 if wins!=1{t.Fatal("expected exactly one ACL CAS winner",wins)}
 var rev int64
 if err:=db.QueryRowContext(ctx,`SELECT revision FROM remote_witness_acl_state_v1 WHERE deployment_id=?`,dep[:]).Scan(&rev);err!=nil||rev!=2{t.Fatal("ACL revision advanced incorrectly",rev,err)}
}

func TestSQLiteIdentityRemoteWitnessControllerAuthorizationRejectsHistoryCorruption(t *testing.T){
 store,db,ctx,wid,dep,adminPub,adminPriv:=witnessACLFixture(t,filepath.Join(t.TempDir(),"history.db"))
 pub,_:=pairingKeys(t)
 proof:=makeWitnessACLRequest(t,wid,dep,sha256.Sum256([]byte("controller")),sha256.Sum256([]byte("cert")),pub,witnessControllerRegister,0,sha256.Sum256([]byte("register")),witnessControllerPermissionRead,adminPriv)
 if err:=store.ApplyControllerAuthorization(ctx,proof);err!=nil{t.Fatal(err)}
 if _,err:=db.ExecContext(ctx,`UPDATE remote_witness_acl_operation_v1 SET payload_digest=zeroblob(32)`);err!=nil{t.Fatal(err)}
 if _,err:=OpenSQLiteRemoteWitnessStore(ctx,db,wid,adminPub);!errors.Is(err,ErrWitnessStore){t.Fatal("corrupt ACL history opened",err)}
}

func TestSQLiteIdentityRemoteWitnessControllerAuthorizationMissingStateFailsClosed(t *testing.T){
 store,db,ctx,wid,dep,adminPub,adminPriv:=witnessACLFixture(t,filepath.Join(t.TempDir(),"missing-acl-state.db"))
 pub,_:=pairingKeys(t)
 proof:=makeWitnessACLRequest(t,wid,dep,sha256.Sum256([]byte("controller")),sha256.Sum256([]byte("cert")),pub,witnessControllerRegister,0,sha256.Sum256([]byte("register")),witnessControllerPermissionRead,adminPriv)
 if _,err:=db.ExecContext(ctx,`DELETE FROM remote_witness_acl_state_v1 WHERE deployment_id=?`,dep[:]);err!=nil{t.Fatal(err)}
 if err:=store.ApplyControllerAuthorization(ctx,proof);!errors.Is(err,ErrWitnessStore){t.Fatal("missing ACL state was reinitialized",err)}
 initial:=identityBackupAnchor{deployment:dep,revision:1,commitment:sha256.Sum256([]byte("acl-initial"))}
 if err:=store.Provision(ctx,initial);!errors.Is(err,ErrWitnessConflict){t.Fatal("existing anchor was reprovisioned",err)}
 if _,err:=OpenSQLiteRemoteWitnessStore(ctx,db,wid,adminPub);!errors.Is(err,ErrWitnessStore){t.Fatal("missing ACL state opened",err)}
}
