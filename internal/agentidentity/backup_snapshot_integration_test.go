//go:build sqliteintegration && cgo

package agentidentity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

func readSQLiteIdentityFile(ctx context.Context, path string) (identityStateSnapshot, error) {
	if ctx == nil || ctx.Err() != nil || path == "" { return nil, errIdentityBackup }
	p := filepath.ToSlash(path)
	if runtime.GOOS == "windows" && !strings.HasPrefix(p, "/") { p = "/" + p }
	u := url.URL{Scheme:"file",Path:p,RawQuery:"mode=ro&immutable=1"}
	db,err := sql.Open("sqlite3",u.String())
	if err != nil { return nil,errIdentityBackup }
	defer db.Close()
	db.SetMaxOpenConns(1)
	if err=db.PingContext(ctx); err!=nil { return nil,errIdentityBackup }
	var integrity string
	if err=db.QueryRowContext(ctx,"PRAGMA integrity_check").Scan(&integrity); err!=nil || integrity!="ok" { return nil,errIdentityBackup }
	return readIdentityState(ctx,db)
}

func readSQLiteIdentityBytes(ctx context.Context,dir string,raw []byte) (identityStateSnapshot,error) {
	if len(raw)==0 || len(raw)>maxIdentityBackupBytes { return nil,errIdentityBackup }
	f,err:=os.CreateTemp(dir,"identity-review-*.db")
	if err!=nil { return nil,errIdentityBackup }
	path:=f.Name()
	if err=f.Close(); err!=nil { _=os.Remove(path); return nil,errIdentityBackup }
	defer os.Remove(path)
	if err=os.WriteFile(path,raw,0600); err!=nil { return nil,errIdentityBackup }
	return readSQLiteIdentityFile(ctx,path)
}

func captureSQLiteIdentityBackup(t *testing.T,ctx context.Context,source *sql.DB,dir string,deployment [32]byte,revision uint64,previous [32]byte,key ed25519.PrivateKey) (identityBackupFixtureData,string) {
	t.Helper()
	path:=filepath.Join(dir,fmt.Sprintf("identity-revision-%d.db",revision))
	if err:=os.Remove(path); err!=nil && !os.IsNotExist(err) { t.Fatal(err) }
	literal:=strings.ReplaceAll(filepath.ToSlash(path),"'","''")
	if _,err:=source.ExecContext(ctx,"VACUUM INTO '"+literal+"'"); err!=nil { t.Fatal("SQLite consistent snapshot",err) }
	info,err:=os.Stat(path)
	if err!=nil || info.Size()<=0 || info.Size()>maxIdentityBackupBytes { t.Fatal("snapshot size",info,err) }
	raw,err:=os.ReadFile(path)
	if err!=nil { t.Fatal(err) }
	state,err:=readSQLiteIdentityFile(ctx,path)
	if err!=nil { t.Fatal("snapshot integrity/state review",err) }
	digest,err:=state.digest()
	if err!=nil { t.Fatal(err) }
	manifest,err:=signIdentityBackup(deployment,revision,previous,digest,raw,key)
	if err!=nil { t.Fatal(err) }
	if err=verifyIdentityBackupContent(manifest,raw,digest,key.Public().(ed25519.PublicKey)); err!=nil { t.Fatal("captured byte binding",err) }
	return identityBackupFixtureData{manifest:manifest,bytes:raw,state:state},path
}

type sqliteSnapshotFixtureStore struct {
	dir,path string
	manifest identityBackupManifest
	signer ed25519.PublicKey
	failBefore,failAfter bool
}

func sameIdentityBackupFixtureData(a,b identityBackupFixtureData) bool {
	da,ea:=a.state.digest()
	db,eb:=b.state.digest()
	return ea==nil && eb==nil && a.manifest==b.manifest && bytes.Equal(a.bytes,b.bytes) && da==db && reflect.DeepEqual(a.state,b.state)
}

func (s *sqliteSnapshotFixtureStore) read(ctx context.Context) (identityBackupFixtureData,error) {
	if s==nil || s.path=="" { return identityBackupFixtureData{},errIdentityBackup }
	raw,err:=os.ReadFile(s.path)
	if err!=nil { return identityBackupFixtureData{},errIdentityBackup }
	state,err:=readSQLiteIdentityFile(ctx,s.path)
	if err!=nil { return identityBackupFixtureData{},errIdentityBackup }
	return identityBackupFixtureData{manifest:s.manifest,bytes:raw,state:state},nil
}

// This test adapter switches between immutable SQLite snapshot files. It
// deliberately does not implement production replacement or durability.
func (s *sqliteSnapshotFixtureStore) commit(ctx context.Context,old,next identityBackupFixtureData) error {
	current,err:=s.read(ctx)
	if err!=nil || !sameIdentityBackupFixtureData(current,old) { return errIdentityBackup }
	if s.failBefore { return errIdentityBackup }
	state,err:=readSQLiteIdentityBytes(ctx,s.dir,next.bytes)
	if err!=nil || !reflect.DeepEqual(state,next.state) { return errIdentityBackup }
	digest,err:=state.digest()
	if err!=nil || verifyIdentityBackupContent(next.manifest,next.bytes,digest,s.signer)!=nil { return errIdentityBackup }
	path:=filepath.Join(s.dir,fmt.Sprintf("committed-revision-%d.db",next.manifest.revision))
	if err=os.WriteFile(path,next.bytes,0600); err!=nil { return errIdentityBackup }
	check,err:=readSQLiteIdentityFile(ctx,path)
	if err!=nil || !reflect.DeepEqual(check,next.state) { return errIdentityBackup }
	s.path=path
	s.manifest=next.manifest
	if s.failAfter { return errIdentityBackup }
	return nil
}

func TestSQLiteIdentityBackupExactBytesAndAnchorOrdering(t *testing.T) {
	ctx,cancel:=context.WithTimeout(context.Background(),60*time.Second)
	defer cancel()
	dir:=t.TempDir()
	live:=openSQLiteIdentityIntegrationFixture(t,filepath.Join(dir,"live.db"))
	store,err:=OpenSQLiteIdentityStore(ctx,live)
	if err!=nil { t.Fatal(err) }
	registry:=NewRegistry()
	pubA,_:=pairingKeys(t)
	bindingA,err:=store.RegisterApproved(ctx,registry,"agent-a","host-a",pubA)
	if err!=nil { t.Fatal(err) }
	genA,err:=store.BeginSession(ctx,bindingA)
	if err!=nil || genA!=1 { t.Fatal("initial generation",genA,err) }
	if err=store.AcceptHeartbeat(ctx,bindingA,genA,5); err!=nil { t.Fatal(err) }

	signer,private:=pairingKeys(t)
	deployment:=sha256.Sum256([]byte("sqlite-backup-real-fixture"))
	old,oldPath:=captureSQLiteIdentityBackup(t,ctx,live,dir,deployment,1,[32]byte{},private)
	oldCommitment,err:=old.manifest.commitment()
	if err!=nil { t.Fatal(err) }
	initial:=identityAnchorRecord{current:identityBackupAnchor{deployment:deployment,revision:1,commitment:oldCommitment}}
	oldAnchor:=initial.current
	if len(old.state)!=1 || old.state[0].sequence!=5 || old.state[0].binding.Revoked { t.Fatal("unexpected real snapshot state") }

	if err=store.Revoke(ctx,registry,"agent-a"); err!=nil { t.Fatal(err) }
	pubB,_:=pairingKeys(t)
	bindingB,err:=store.RegisterApproved(ctx,registry,"agent-b","host-a",pubB)
	if err!=nil { t.Fatal(err) }
	genB,err:=store.BeginSession(ctx,bindingB)
	if err!=nil || genB!=1 { t.Fatal("second generation",genB,err) }
	if err=store.AcceptHeartbeat(ctx,bindingB,genB,7); err!=nil { t.Fatal(err) }
	next,nextPath:=captureSQLiteIdentityBackup(t,ctx,live,dir,deployment,2,oldCommitment,private)
	if nextPath==oldPath || len(next.state)!=2 || !next.state[0].binding.Revoked || next.state[1].sequence!=7 { t.Fatal("unexpected successor snapshot") }
	if err=validateIdentityStateSuccessor(old.state,next.state); err!=nil { t.Fatal("real SQLite successor",err) }

	// The exact bytes, not a synthetic label, are signed and reopened.
	oldDigest,_:=old.state.digest()
	nextDigest,_:=next.state.digest()
	if err=verifyIdentityBackupContent(old.manifest,old.bytes,oldDigest,signer); err!=nil { t.Fatal(err) }
	if err=verifyIdentityBackupContent(next.manifest,next.bytes,nextDigest,signer); err!=nil { t.Fatal(err) }
	if _,err=reviewIdentityStateSuccessor(oldAnchor,old.manifest,next.manifest,old.bytes,next.bytes,old.state,next.state,signer); err!=nil { t.Fatal("real SQLite manifest/state binding",err) }

	tampered:=append([]byte(nil),next.bytes...)
	tampered[len(tampered)-1]^=0x01
	if err=verifyIdentityBackupContent(next.manifest,tampered,nextDigest,signer); err!=errIdentityBackup { t.Fatal("modified SQLite bytes accepted",err) }
	// Corrupt the SQLite header separately; integrity checking must reject it.
	corruptHeader:=append([]byte(nil),next.bytes...)
	corruptHeader[0]^=0x01
	if _,err=readSQLiteIdentityBytes(ctx,dir,corruptHeader); err==nil { t.Fatal("corrupt SQLite header passed integrity review") }
	wrongStateManifest,err:=signIdentityBackup(deployment,2,oldCommitment,oldDigest,next.bytes,private)
	if err!=nil { t.Fatal(err) }
	if err=verifyIdentityBackupContent(wrongStateManifest,next.bytes,nextDigest,signer); err!=errIdentityBackup { t.Fatal("valid signature with mismatched logical state accepted",err) }

	for _,tc:=range []struct{name string;failBefore,failAfter,wantSuccess,wantNext bool}{
		{name:"success",wantSuccess:true,wantNext:true},
		{name:"crash before database commit",failBefore:true},
		{name:"crash after database commit",failAfter:true,wantNext:true},
	}{
		t.Run(tc.name,func(t *testing.T){
			a:=&memoryIdentityAnchor{record:initial}
			db:=&sqliteSnapshotFixtureStore{dir:t.TempDir(),path:oldPath,manifest:old.manifest,signer:signer,failBefore:tc.failBefore,failAfter:tc.failAfter}
			if err:=inspectIdentityAnchor(ctx,a,db,signer); err!=nil { t.Fatal("initial exact snapshot",err) }
			err:=advanceIdentityAnchor(ctx,a,db,next,signer)
			if (err==nil)!=tc.wantSuccess { t.Fatal("unexpected transaction result",err) }
			if (db.manifest==next.manifest)!=tc.wantNext { t.Fatal("wrong SQLite snapshot after interruption") }
			if tc.wantSuccess {
				if err:=inspectIdentityAnchor(ctx,a,db,signer); err!=nil { t.Fatal("committed snapshot rejected",err) }
				// Restoring the older, still correctly signed database must fail.
				db.path=oldPath;db.manifest=old.manifest
				if err:=inspectIdentityAnchor(ctx,a,db,signer); err!=errIdentityBackup { t.Fatal("old signed SQLite snapshot accepted",err) }
			} else {
				// A process restart sees the persisted pending intent and must
				// reject both the predecessor and committed-successor states.
				if err:=inspectIdentityAnchor(ctx,a,db,signer); err!=errIdentityBackup { t.Fatal("interrupted transaction accepted",err) }
			}
		})
	}
}
