//go:build sqliteintegration && cgo

package agentidentity

import (
 "context"
 "crypto/sha256"
 "errors"
 "path/filepath"
 "testing"
 "time"
)

func TestSQLiteIdentityRemoteWitnessSignedTransition(t *testing.T){
 ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second);defer cancel()
 db:=openSQLiteIdentityIntegrationFixture(t,filepath.Join(t.TempDir(),"witness.db"))
 cp,ck:=pairingKeys(t);wp,wk:=pairingKeys(t)
 wid:=sha256.Sum256([]byte("witness"));dep:=sha256.Sum256([]byte("deployment"));op:=sha256.Sum256([]byte("operation"))
 s,err:=InitSQLiteRemoteWitnessStore(ctx,db,wid,cp);if err!=nil{t.Fatal(err)}
 first:=identityBackupAnchor{deployment:dep,revision:1,commitment:sha256.Sum256([]byte("initial"))}
 if err=s.Provision(ctx,first);err!=nil{t.Fatal(err)}
 old:=identityAnchorRecord{current:first}
 state:=sha256.Sum256([]byte("state"));backup:=[]byte("snapshot")
 m,err:=signIdentityBackup(dep,2,first.commitment,state,backup,ck);if err!=nil{t.Fatal(err)}
 c,err:=m.commitment();if err!=nil{t.Fatal(err)}
 pending:=identityAnchorRecord{current:first,pending:identityBackupAnchor{deployment:dep,revision:2,commitment:c}}
 stable:=identityAnchorRecord{current:pending.pending}
 attempt:=func(kind witnessTransitionKind)*witnessTransitionAttempt{
  t.Helper()
  a,e:=newWitnessTransitionAttempt(ctx,kind,wid,op,pending,ck,wp);if e!=nil{t.Fatal(e)};return a
 }
 a:=attempt(witnessPrepare)
 if _,e:=newWitnessTransitionAttempt(context.Background(),witnessPrepare,wid,op,pending,ck,wp);e==nil{t.Fatal("unbounded request accepted")}
 for _,tc:=range []struct{name string;mutate func(*witnessTransitionRequest)}{
  {"signature",func(r *witnessTransitionRequest){r.signature[0]^=1}},
  {"challenge",func(r *witnessTransitionRequest){r.challenge[0]^=1}},
  {"operation",func(r *witnessTransitionRequest){r.operationID[0]^=1}},
  {"kind",func(r *witnessTransitionRequest){r.kind=witnessFinalize}},
  {"witness",func(r *witnessTransitionRequest){r.witnessID[0]^=1}},
  {"candidate",func(r *witnessTransitionRequest){r.pending.pending.commitment[0]^=1}},
 }{
  t.Run(tc.name,func(t *testing.T){
   r:=a.request;tc.mutate(&r)
   if _,e:=s.signedTransitionFixture(ctx,r,m,witnessFinalizeProof{},wk);e==nil{t.Fatal("tampered request accepted")}
   if got,e:=s.Read(ctx,dep);e!=nil||got!=old{t.Fatal("invalid request mutated anchor",e)}
  })
 }
 if _,e:=s.signedTransitionFixture(ctx,a.request,m,witnessFinalizeProof{},ck);e==nil{t.Fatal("controller key accepted as witness key")}
 prepared,err:=s.signedTransitionFixture(ctx,a.request,m,witnessFinalizeProof{},wk);if err!=nil{t.Fatal(err)}
 if err=a.consume(prepared);err!=nil{t.Fatal(err)}
 if err=a.consume(prepared);!errors.Is(err,ErrWitnessStore){t.Fatal("reused prepare receipt accepted",err)}
 if _,e:=s.signedTransitionFixture(ctx,a.request,m,witnessFinalizeProof{},wk);e==nil{t.Fatal("prepare replay accepted")}
 fresh:=attempt(witnessPrepare)
 if e:=fresh.consume(prepared);e==nil{t.Fatal("old receipt accepted for new request")}
 f:=attempt(witnessFinalize)
 if _,e:=s.signedTransitionFixture(ctx,f.request,m,witnessFinalizeProof{},wk);e==nil{t.Fatal("missing finalize proof accepted")}
 if got,e:=s.Read(ctx,dep);e!=nil||got!=pending{t.Fatal("pending changed",e)}
 proof,err:=signWitnessFinalizeProof(wid,pending,op,m,backup,state,ck);if err!=nil{t.Fatal(err)}
 finalized,err:=s.signedTransitionFixture(ctx,f.request,m,proof,wk);if err!=nil{t.Fatal(err)}
 // A Prepare receipt cannot satisfy Finalize, even with the same operation.
 other:=attempt(witnessFinalize)
 if e:=other.consume(prepared);e==nil{t.Fatal("cross-operation receipt accepted")}
 // Test receipt mutation with the same exact outstanding request without
 // copying a used mutex; create isolated verifier instances for the fixture.
 for _,tc:=range []struct{name string;mutate func(*witnessTransitionReceipt)}{
  {"request digest",func(r *witnessTransitionReceipt){r.requestDigest[0]^=1}},
  {"outer signature",func(r *witnessTransitionReceipt){r.signature[0]^=1}},
  {"snapshot signature",func(r *witnessTransitionReceipt){r.snapshot.signature[0]^=1}},
  {"operation",func(r *witnessTransitionReceipt){r.snapshot.operationID[0]^=1}},
  {"state",func(r *witnessTransitionReceipt){r.snapshot.record=pending}},
 }{
  t.Run(tc.name,func(t *testing.T){
   verifier:=&witnessTransitionAttempt{ctx:ctx,request:f.request,witnessKey:wp}
   r:=finalized;tc.mutate(&r)
   if e:=verifier.consume(r);e==nil{t.Fatal("tampered receipt accepted")}
   if e:=verifier.consume(finalized);e==nil{t.Fatal("failed verifier reused")}
  })
 }
 expired,stop:=context.WithTimeout(context.Background(),time.Minute);stop()
 expiredVerifier:=&witnessTransitionAttempt{ctx:expired,request:f.request,witnessKey:wp}
 if e:=expiredVerifier.consume(finalized);e==nil{t.Fatal("cancelled receipt accepted")}
 if err=f.consume(finalized);err!=nil{t.Fatal(err)}
 if _,e:=s.signedTransitionFixture(ctx,f.request,m,proof,wk);e==nil{t.Fatal("finalize replay accepted")}
 if got,e:=s.Read(ctx,dep);e!=nil||got!=stable{t.Fatal("finalize state mismatch",e)}
}
