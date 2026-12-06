//go:build sqliteintegration && cgo

package agentidentity

import (
	"context"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"sync"
	"testing"
)

func TestSQLiteIdentityRemoteWitnessSignedRead(t *testing.T){
	ctx:=context.Background()
	db:=openSQLiteIdentityIntegrationFixture(t,filepath.Join(t.TempDir(),"witness.db"))
	controllerPub,controllerPriv:=pairingKeys(t)
	witnessPub,witnessPriv:=pairingKeys(t)
	wid:=sha256.Sum256([]byte("witness"))
	dep:=sha256.Sum256([]byte("deployment"))
	op:=sha256.Sum256([]byte("operation"))
	store,err:=InitSQLiteRemoteWitnessStore(ctx,db,wid,controllerPub)
	if err!=nil{t.Fatal(err)}
	first:=identityBackupAnchor{deployment:dep,revision:1,commitment:sha256.Sum256([]byte("initial"))}
	if err=store.Provision(ctx,first);err!=nil{t.Fatal(err)}
	stable:=identityAnchorRecord{current:first}
	newChallenge:=func()*witnessReadChallenge{
		t.Helper()
		c,e:=newWitnessReadChallenge(wid,dep,witnessPub)
		if e!=nil{t.Fatal(e)}
		return c
	}
	read:=func(c *witnessReadChallenge)witnessReadReceipt{
		t.Helper()
		r,e:=store.signedReadFixture(ctx,dep,c.nonce,witnessPriv)
		if e!=nil{t.Fatal(e)}
		return r
	}
	check:=func(c *witnessReadChallenge,r witnessReadReceipt,want identityAnchorRecord,wantOp [32]byte){
		t.Helper()
		got,gotOp,e:=c.consume(ctx,r)
		if e!=nil||got!=want||gotOp!=wantOp{t.Fatal("signed read mismatch",e)}
	}
	reject:=func(c *witnessReadChallenge,r witnessReadReceipt){
		t.Helper()
		if _,_,e:=c.consume(ctx,r);!errors.Is(e,ErrWitnessStore){t.Fatal("invalid or reused receipt accepted",e)}
	}
	c:=newChallenge()
	old:=read(c)
	check(c,old,stable,[32]byte{})
	reject(c,old)
	if _,e:=store.signedReadFixture(ctx,dep,newChallenge().nonce,controllerPriv);!errors.Is(e,ErrWitnessStore){t.Fatal("controller key reused as witness key",e)}
	if _,e:=store.signedReadFixture(ctx,dep,[32]byte{},witnessPriv);!errors.Is(e,ErrWitnessStore){t.Fatal("zero challenge accepted",e)}
	if _,e:=store.signedReadFixture(ctx,sha256.Sum256([]byte("missing")),newChallenge().nonce,witnessPriv);!errors.Is(e,ErrWitnessStore){t.Fatal("missing anchor signed",e)}
	state:=sha256.Sum256([]byte("state"))
	backup:=[]byte("snapshot")
	m,err:=signIdentityBackup(dep,2,first.commitment,state,backup,controllerPriv)
	if err!=nil{t.Fatal(err)}
	commitment,err:=m.commitment()
	if err!=nil{t.Fatal(err)}
	pending:=identityAnchorRecord{current:first,pending:identityBackupAnchor{deployment:dep,revision:2,commitment:commitment}}
	if err=store.stageFixture(ctx,stable,pending,m,op);err!=nil{t.Fatal(err)}
	c=newChallenge()
	reject(c,old)
	reject(c,read(c)) // failed verification also consumes the request
	c=newChallenge()
	check(c,read(c),pending,op)
	for _,tc:=range []struct{name string;mutate func(*witnessReadReceipt)}{
		{"signature",func(r *witnessReadReceipt){r.signature[0]^=1}},
		{"witness",func(r *witnessReadReceipt){r.witnessID[0]^=1}},
		{"deployment",func(r *witnessReadReceipt){r.record.current.deployment[0]^=1}},
		{"challenge",func(r *witnessReadReceipt){r.challenge[0]^=1}},
		{"revision",func(r *witnessReadReceipt){r.record.current.revision++}},
		{"commitment",func(r *witnessReadReceipt){r.record.current.commitment[0]^=1}},
		{"candidate",func(r *witnessReadReceipt){r.record.pending.commitment[0]^=1}},
		{"operation",func(r *witnessReadReceipt){r.operationID[0]^=1}},
		{"state",func(r *witnessReadReceipt){r.record.pending=identityBackupAnchor{};r.operationID=[32]byte{}}},
	}{
		t.Run(tc.name,func(t *testing.T){
			c:=newChallenge()
			r:=read(c)
			tc.mutate(&r)
			reject(c,r)
		})
	}
	c,err=newWitnessReadChallenge(wid,dep,controllerPub)
	if err!=nil{t.Fatal(err)}
	reject(c,read(c))
	c=newChallenge()
	r:=read(c)
	cancelled,cancel:=context.WithCancel(ctx);cancel()
	if _,_,e:=c.consume(cancelled,r);!errors.Is(e,ErrWitnessStore){t.Fatal("cancelled verification accepted",e)}
	reject(c,r)
	proof,err:=signWitnessFinalizeProof(wid,pending,op,m,backup,state,controllerPriv)
	if err!=nil{t.Fatal(err)}
	stable=identityAnchorRecord{current:pending.pending}
	if err=store.finalizeFixture(ctx,pending,stable,op,proof);err!=nil{t.Fatal(err)}
	c=newChallenge()
	check(c,read(c),stable,op)
	// Concurrent consumers cannot both accept a single receipt.
	c=newChallenge()
	r=read(c)
	var wg sync.WaitGroup
	results:=make(chan error,8)
	for i:=0;i<8;i++{
		wg.Add(1)
		go func(){defer wg.Done();_,_,e:=c.consume(ctx,r);results<-e}()
	}
	wg.Wait();close(results)
	wins:=0
	for e:=range results{if e==nil{wins++}else if !errors.Is(e,ErrWitnessStore){t.Fatal(e)}}
	if wins!=1{t.Fatal("one-shot challenge accepted",wins,"times")}
}
