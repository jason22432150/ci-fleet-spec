//go:build sqliteintegration && cgo

package agentidentity

import (
	"context"
	"crypto/sha256"
	"path/filepath"
	"testing"
	"time"
)

func TestSQLiteIdentityBackupState(t *testing.T) {
	ctx,cancel := context.WithTimeout(context.Background(),30*time.Second)
	defer cancel()
	db := openSQLiteIdentityIntegrationFixture(t,filepath.Join(t.TempDir(),"identity.db"))
	if _,err := readIdentityState(ctx,db); err != errIdentityBackup { t.Fatal("missing schema accepted",err) }
	store,err := OpenSQLiteIdentityStore(ctx,db)
	if err != nil { t.Fatal(err) }
	reg := NewRegistry()
	pub,_ := pairingKeys(t)
	b,err := store.RegisterApproved(ctx,reg,"agent-a","host-a",pub)
	if err != nil { t.Fatal(err) }
	gen,err := store.BeginSession(ctx,b)
	if err != nil { t.Fatal(err) }
	if err = store.AcceptHeartbeat(ctx,b,gen,5); err != nil { t.Fatal(err) }
	before,err := readIdentityState(ctx,db)
	if err != nil || len(before)!=1 || before[0].sequence!=5 { t.Fatal("before",err) }
	p,err := before.digest()
	if err != nil { t.Fatal(err) }
	if err = store.Revoke(ctx,reg,"agent-a"); err != nil { t.Fatal(err) }
	pubB,_ := pairingKeys(t)
	if _,err = store.RegisterApproved(ctx,reg,"agent-b","host-a",pubB); err != nil { t.Fatal(err) }
	after,err := readIdentityState(ctx,db)
	if err != nil || len(after)!=2 || !after[0].binding.Revoked { t.Fatal("after",err) }
	n,err := after.digest()
	if err != nil || n==p { t.Fatal("digest unchanged",err) }
	again,err := readIdentityState(ctx,db)
	if err != nil { t.Fatal(err) }
	d,err := again.digest()
	if err != nil || d!=n { t.Fatal("nondeterministic digest",err) }
	if err = validateIdentityStateSuccessor(before,after); err != nil { t.Fatal("valid transition",err) }

	signer,priv := pairingKeys(t)
	deployment := sha256.Sum256([]byte("fixture"))
	// Synthetic backup bytes: actual logical rows came from SQLite.
	oldBytes,newBytes := []byte("old fixture"),[]byte("new fixture")
	old,err := signIdentityBackup(deployment,1,[32]byte{},p,oldBytes,priv)
	if err != nil { t.Fatal(err) }
	c,err := old.commitment()
	if err != nil { t.Fatal(err) }
	anchor := identityBackupAnchor{deployment:deployment,revision:1,commitment:c}
	next,err := signIdentityBackup(deployment,2,c,n,newBytes,priv)
	if err != nil { t.Fatal(err) }
	current,err := reviewIdentityStateSuccessor(anchor,old,next,oldBytes,newBytes,before,after,signer)
	if err != nil || current.revision!=2 { t.Fatal("review",err) }
	rollback,err := signIdentityBackup(deployment,3,current.commitment,p,oldBytes,priv)
	if err != nil { t.Fatal(err) }
	if _,err = reviewIdentityStateSuccessor(current,next,rollback,newBytes,oldBytes,after,before,signer); err != errIdentityBackup { t.Fatal("signed rollback accepted",err) }
	for _,name := range []string{"host","key","sequence","generation","revoked mutation","delete","duplicate","order"} {
		t.Run(name,func(t *testing.T){
			bad := append(identityStateSnapshot(nil),after...)
			switch name {
			case "host": bad[0].binding.HostID="host-b"
			case "key": bad[0].binding.KeyFingerprint=bad[1].binding.KeyFingerprint
			case "sequence": bad[0].sequence--
			case "generation": bad[0].generation--
			case "revoked mutation": bad[0].generation++
			case "delete": bad=bad[1:]
			case "duplicate": bad=append(bad,bad[1])
			case "order": bad[0],bad[1]=bad[1],bad[0]
			}
			if err := validateIdentityStateSuccessor(after,bad); err != errIdentityBackup { t.Fatal("unsafe successor accepted",err) }
		})
	}
	// Missing session and orphan session must not produce a digest.
	if _,err=db.ExecContext(ctx,"DELETE FROM agent_session_v1 WHERE agent_id='agent-a'"); err!=nil { t.Fatal(err) }
	if got,err:=readIdentityState(ctx,db); got!=nil || err!=errIdentityBackup { t.Fatal("missing session accepted",err) }
	if _,err=db.ExecContext(ctx,"INSERT INTO agent_session_v1(agent_id,generation,last_sequence) VALUES('agent-a',2,5),('orphan',0,0)"); err!=nil { t.Fatal(err) }
	if got,err:=readIdentityState(ctx,db); got!=nil || err!=errIdentityBackup { t.Fatal("orphan session accepted",err) }
}
