//go:build sqliteintegration && cgo

package agentidentity

import("context";"crypto/ed25519";"crypto/sha256";"errors";"path/filepath";"sync";"testing";"time")

func mustWitnessFinalizeProof(t *testing.T,wid [32]byte,pending identityAnchorRecord,op [32]byte,m identityBackupManifest,backup []byte,state [32]byte,key ed25519.PrivateKey)witnessFinalizeProof{
 t.Helper()
 p,err:=signWitnessFinalizeProof(wid,pending,op,m,backup,state,key);if err!=nil{t.Fatal("sign finalize",err)}
 return p
}

func TestSQLiteIdentityRemoteWitnessProvisionAndCAS(t *testing.T){
 ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second);defer cancel()
 path:=filepath.Join(t.TempDir(),"witness.db")
 db:=openSQLiteIdentityIntegrationFixture(t,path)
 pub,priv:=pairingKeys(t);wid:=sha256.Sum256([]byte("witness"));store,err:=InitSQLiteRemoteWitnessStore(ctx,db,wid,pub);if err!=nil{t.Fatal(err)}
 dep:=sha256.Sum256([]byte("deployment"));first:=identityBackupAnchor{deployment:dep,revision:1,commitment:sha256.Sum256([]byte("first"))}
 if err=store.Provision(ctx,first);err!=nil{t.Fatal(err)};if err=store.Provision(ctx,first);!errors.Is(err,ErrWitnessConflict){t.Fatal("duplicate provision accepted",err)}
 old,err:=store.Read(ctx,dep);if err!=nil||!old.stable(){t.Fatal("initial read",err)}
 state:=sha256.Sum256([]byte("state"));manifest,err:=signIdentityBackup(dep,2,first.commitment,state,[]byte("snapshot"),priv);if err!=nil{t.Fatal(err)}
 commitment,err:=manifest.commitment();if err!=nil{t.Fatal(err)}
 next:=identityAnchorRecord{current:first,pending:identityBackupAnchor{deployment:dep,revision:2,commitment:commitment}}
 badManifest:=manifest
 badManifest.signature[0]^=1
 badCommitment,err:=badManifest.commitment();if err!=nil{t.Fatal(err)}
 badNext:=next;badNext.pending.commitment=badCommitment
 if err=store.stageFixture(ctx,old,badNext,badManifest,sha256.Sum256([]byte("invalid signer")));!errors.Is(err,ErrWitnessStore){t.Fatal("invalid signature accepted",err)}
 if got,e:=store.Read(ctx,dep);e!=nil||got!=old{t.Fatal("invalid signature mutated anchor",e)}
 const workers=12;var wg sync.WaitGroup;results:=make(chan error,workers)
 for i:=0;i<workers;i++{wg.Add(1);go func(i int){defer wg.Done();op:=sha256.Sum256([]byte{byte(i+1)});results<-store.stageFixture(ctx,old,next,manifest,op)}(i)}
 wg.Wait();close(results);wins:=0;for e:=range results{if e==nil{wins++}else if !errors.Is(e,ErrWitnessConflict){t.Fatal("unexpected CAS error",e)}}
 if wins!=1{t.Fatal("expected one CAS winner",wins)}
 pending,err:=store.Read(ctx,dep);if err!=nil||pending.pending!=next.pending{t.Fatal("pending readback",err)}
 if err=db.Close();err!=nil{t.Fatal("close pending database",err)}
 db=openSQLiteIdentityIntegrationFixture(t,path)
 reopened,err:=OpenSQLiteRemoteWitnessStore(ctx,db,wid,pub);if err!=nil{t.Fatal(err)}
 if got,e:=reopened.Read(ctx,dep);e!=nil||got!=pending{t.Fatal("pending restart read",e)}
 var raw []byte;if err=db.QueryRowContext(ctx,`SELECT pending_operation_id FROM remote_witness_anchor_v1 WHERE deployment_id=?`,dep[:]).Scan(&raw);err!=nil{t.Fatal(err)}
 var op [32]byte;copy(op[:],raw);stable:=identityAnchorRecord{current:next.pending}
 proof:=mustWitnessFinalizeProof(t,wid,pending,op,manifest,[]byte("snapshot"),state,priv)
 wrongOp:=op;wrongOp[0]^=1
 // A valid assertion for the wrong operation must still fail the CAS.
 wrongProof:=mustWitnessFinalizeProof(t,wid,pending,wrongOp,manifest,[]byte("snapshot"),state,priv)
 if err=reopened.finalizeFixture(ctx,pending,stable,wrongOp,wrongProof);!errors.Is(err,ErrWitnessConflict){t.Fatal("wrong operation accepted",err)}
 if got,e:=reopened.Read(ctx,dep);e!=nil||got!=pending{t.Fatal("wrong operation changed pending",e)}
 if err=reopened.finalizeFixture(ctx,pending,stable,op,proof);err!=nil{t.Fatal("finalize",err)}
 if err=db.Close();err!=nil{t.Fatal("close stable database",err)}
 db=openSQLiteIdentityIntegrationFixture(t,path)
 reopened,err=OpenSQLiteRemoteWitnessStore(ctx,db,wid,pub);if err!=nil{t.Fatal(err)}
 if got,e:=reopened.Read(ctx,dep);e!=nil||got!=stable{t.Fatal("stable reopen readback",e)}
 if err=reopened.finalizeFixture(ctx,pending,stable,op,proof);!errors.Is(err,ErrWitnessConflict){t.Fatal("duplicate finalize accepted",err)}
 // A new, correctly signed successor must not reuse a completed operation ID.
 m3,err:=signIdentityBackup(dep,3,stable.current.commitment,state,[]byte("snapshot three"),priv);if err!=nil{t.Fatal(err)}
 c3,err:=m3.commitment();if err!=nil{t.Fatal(err)}
 next3:=identityAnchorRecord{current:stable.current,pending:identityBackupAnchor{deployment:dep,revision:3,commitment:c3}}
 if err=reopened.stageFixture(ctx,stable,next3,m3,op);!errors.Is(err,ErrWitnessConflict){t.Fatal("reused operation ID accepted",err)}
 if got,e:=reopened.Read(ctx,dep);e!=nil||got!=stable{t.Fatal("replay was not rolled back",e)}
 op3:=sha256.Sum256([]byte("fresh operation three"))
 if err=reopened.stageFixture(ctx,stable,next3,m3,op3);err!=nil{t.Fatal("fresh operation rejected",err)}
 stable3:=identityAnchorRecord{current:next3.pending}
 if err=reopened.finalizeFixture(ctx,next3,stable3,op3,mustWitnessFinalizeProof(t,wid,next3,op3,m3,[]byte("snapshot three"),state,priv));err!=nil{t.Fatal(err)}
 m4,err:=signIdentityBackup(dep,4,stable3.current.commitment,state,[]byte("snapshot four"),priv);if err!=nil{t.Fatal(err)}
 c4,err:=m4.commitment();if err!=nil{t.Fatal(err)}
 next4:=identityAnchorRecord{current:stable3.current,pending:identityBackupAnchor{deployment:dep,revision:4,commitment:c4}}
 if err=reopened.stageFixture(ctx,stable3,next4,m4,op);!errors.Is(err,ErrWitnessConflict){t.Fatal("older completed ID reused",err)}
 if got,e:=reopened.Read(ctx,dep);e!=nil||got!=stable3{t.Fatal("older replay mutated anchor",e)}
}

func TestSQLiteIdentityRemoteWitnessRejectsMissingAndInvalidProvision(t *testing.T){
 ctx:=context.Background();db:=openSQLiteIdentityIntegrationFixture(t,filepath.Join(t.TempDir(),"witness.db"))
 pub,_:=pairingKeys(t);store,err:=InitSQLiteRemoteWitnessStore(ctx,db,sha256.Sum256([]byte("witness")),pub);if err!=nil{t.Fatal(err)}
 dep:=sha256.Sum256([]byte("missing"));if _,err=store.Read(ctx,dep);!errors.Is(err,ErrWitnessStore){t.Fatal("missing anchor auto-created",err)}
 bad:=identityBackupAnchor{deployment:dep,revision:2,commitment:sha256.Sum256([]byte("bad"))};if err=store.Provision(ctx,bad);!errors.Is(err,ErrWitnessStore){t.Fatal("non-genesis provision accepted",err)}
}

func TestSQLiteIdentityRemoteWitnessExplicitInitAndPinnedKey(t *testing.T){
 ctx:=context.Background()
 path:=filepath.Join(t.TempDir(),"witness.db")
 db:=openSQLiteIdentityIntegrationFixture(t,path)
 pub,_:=pairingKeys(t);other,_:=pairingKeys(t);wid:=sha256.Sum256([]byte("witness"))
 if _,err:=OpenSQLiteRemoteWitnessStore(ctx,db,wid,pub);!errors.Is(err,ErrWitnessStore){t.Fatal("missing schema opened",err)}
 var count int
 if err:=db.QueryRowContext(ctx,`SELECT count(*) FROM sqlite_master WHERE name LIKE 'remote_witness_%'`).Scan(&count);err!=nil||count!=0{t.Fatal("open created schema",err,count)}
 if _,err:=InitSQLiteRemoteWitnessStore(ctx,db,wid,pub);err!=nil{t.Fatal(err)}
 if _,err:=InitSQLiteRemoteWitnessStore(ctx,db,wid,pub);!errors.Is(err,ErrWitnessStore){t.Fatal("second init accepted",err)}
 if err:=db.Close();err!=nil{t.Fatal(err)}
 db=openSQLiteIdentityIntegrationFixture(t,path)
 if _,err:=OpenSQLiteRemoteWitnessStore(ctx,db,wid,other);!errors.Is(err,ErrWitnessStore){t.Fatal("replacement controller key accepted",err)}
 if _,err:=OpenSQLiteRemoteWitnessStore(ctx,db,sha256.Sum256([]byte("other witness")),pub);!errors.Is(err,ErrWitnessStore){t.Fatal("replacement witness ID accepted",err)}
 if _,err:=OpenSQLiteRemoteWitnessStore(ctx,db,wid,pub);err!=nil{t.Fatal("pinned identity rejected",err)}
 if _,err:=db.ExecContext(ctx,`DROP TABLE remote_witness_operation_v2`);err!=nil{t.Fatal(err)}
 if _,err:=OpenSQLiteRemoteWitnessStore(ctx,db,wid,pub);!errors.Is(err,ErrWitnessStore){t.Fatal("missing operation table accepted",err)}
 if _,err:=InitSQLiteRemoteWitnessStore(ctx,db,wid,pub);!errors.Is(err,ErrWitnessStore){t.Fatal("partial schema reinitialized",err)}
}

func TestSQLiteIdentityRemoteWitnessHistoryConsistency(t *testing.T){
 for _,tc:=range []struct{name,mutation string;pending bool}{
  {"missing earlier revision",`DELETE FROM remote_witness_operation_v2 WHERE revision=2`,false},
  {"wrong current commitment",`UPDATE remote_witness_operation_v2 SET commitment=randomblob(32) WHERE revision=3`,false},
  {"wrong last operation",`UPDATE remote_witness_anchor_v1 SET last_operation_id=zeroblob(32)`,false},
  {"missing pending history",`DELETE FROM remote_witness_operation_v2 WHERE revision=4`,true},
  {"orphan history",`DELETE FROM remote_witness_anchor_v1`,false},
 }{
  t.Run(tc.name,func(t *testing.T){
   ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second);defer cancel()
   db:=openSQLiteIdentityIntegrationFixture(t,filepath.Join(t.TempDir(),"witness.db"))
   pub,priv:=pairingKeys(t);wid:=sha256.Sum256([]byte("witness"))
   store,err:=InitSQLiteRemoteWitnessStore(ctx,db,wid,pub);if err!=nil{t.Fatal(err)}
   dep:=sha256.Sum256([]byte("deployment"));state:=sha256.Sum256([]byte("state"))
   first:=identityBackupAnchor{deployment:dep,revision:1,commitment:sha256.Sum256([]byte("initial"))}
   if err=store.Provision(ctx,first);err!=nil{t.Fatal(err)}
   stable:=identityAnchorRecord{current:first}
   var pending identityAnchorRecord
   var manifest identityBackupManifest
   var op [32]byte
   for rev:=uint64(2);rev<=4;rev++{
    manifest,err=signIdentityBackup(dep,rev,stable.current.commitment,state,[]byte{byte(rev)},priv);if err!=nil{t.Fatal(err)}
    c,e:=manifest.commitment();if e!=nil{t.Fatal(e)}
    pending=identityAnchorRecord{current:stable.current,pending:identityBackupAnchor{deployment:dep,revision:rev,commitment:c}}
    op=sha256.Sum256([]byte{byte(rev)})
    if rev==4&&!tc.pending{break}
    if err=store.stageFixture(ctx,stable,pending,manifest,op);err!=nil{t.Fatal(err)}
    if rev==4{break}
    stable=identityAnchorRecord{current:pending.pending}
    if err=store.finalizeFixture(ctx,pending,stable,op,mustWitnessFinalizeProof(t,wid,pending,op,manifest,[]byte{byte(rev)},state,priv));err!=nil{t.Fatal(err)}
   }
   if _,err=db.ExecContext(ctx,tc.mutation);err!=nil{t.Fatal(err)}
   if _,err=OpenSQLiteRemoteWitnessStore(ctx,db,wid,pub);!errors.Is(err,ErrWitnessStore){t.Fatal("inconsistent database opened",err)}
   if _,err=store.Read(ctx,dep);!errors.Is(err,ErrWitnessStore){t.Fatal("inconsistent anchor read",err)}
   if tc.pending{
    if err=store.finalizeFixture(ctx,pending,identityAnchorRecord{current:pending.pending},op,mustWitnessFinalizeProof(t,wid,pending,op,manifest,[]byte{4},state,priv));err==nil{t.Fatal("corrupt pending finalized")}
    var s string;if err=db.QueryRowContext(ctx,`SELECT state FROM remote_witness_anchor_v1`).Scan(&s);err!=nil||s!="PENDING"{t.Fatal("pending changed",s,err)}
   }else if tc.name=="orphan history"{
    if err=store.Provision(ctx,first);err==nil{t.Fatal("orphan deployment reprovisioned")}
   }else{
    if err=store.stageFixture(ctx,stable,pending,manifest,op);err==nil{t.Fatal("corrupt history advanced")}
    var rev int64;var s string
    if err=db.QueryRowContext(ctx,`SELECT revision,state FROM remote_witness_anchor_v1`).Scan(&rev,&s);err!=nil||rev!=3||s!="STABLE"{t.Fatal("stable state changed",rev,s,err)}
   }
  })
 }
}

func TestSQLiteIdentityRemoteWitnessRejectsSchemaDrift(t *testing.T){
 ctx:=context.Background()
 db:=openSQLiteIdentityIntegrationFixture(t,filepath.Join(t.TempDir(),"witness.db"))
 pub,_:=pairingKeys(t);wid:=sha256.Sum256([]byte("witness"))
 if _,err:=InitSQLiteRemoteWitnessStore(ctx,db,wid,pub);err!=nil{t.Fatal(err)}
 // Identical column names are not sufficient when uniqueness constraints disappear.
 if _,err:=db.ExecContext(ctx,`DROP TABLE remote_witness_operation_v2; CREATE TABLE remote_witness_operation_v2(deployment_id BLOB,operation_id BLOB,revision INTEGER,commitment BLOB)`);err!=nil{t.Fatal(err)}
 if _,err:=OpenSQLiteRemoteWitnessStore(ctx,db,wid,pub);!errors.Is(err,ErrWitnessStore){t.Fatal("weakened schema accepted",err)}
}

func TestSQLiteIdentityRemoteWitnessFinalizeAssertion(t *testing.T){
 ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second);defer cancel()
 db:=openSQLiteIdentityIntegrationFixture(t,filepath.Join(t.TempDir(),"witness.db"))
 pub,priv:=pairingKeys(t);_,other:=pairingKeys(t)
 wid:=sha256.Sum256([]byte("witness"));dep:=sha256.Sum256([]byte("deployment"));op:=sha256.Sum256([]byte("operation"))
 store,err:=InitSQLiteRemoteWitnessStore(ctx,db,wid,pub);if err!=nil{t.Fatal(err)}
 first:=identityBackupAnchor{deployment:dep,revision:1,commitment:sha256.Sum256([]byte("initial"))}
 if err=store.Provision(ctx,first);err!=nil{t.Fatal(err)}
 state:=sha256.Sum256([]byte("state"));backup:=[]byte("actual fixture snapshot")
 m,err:=signIdentityBackup(dep,2,first.commitment,state,backup,priv);if err!=nil{t.Fatal(err)}
 c,err:=m.commitment();if err!=nil{t.Fatal(err)}
 pending:=identityAnchorRecord{current:first,pending:identityBackupAnchor{deployment:dep,revision:2,commitment:c}}
 stable:=identityAnchorRecord{current:pending.pending}
 if err=store.stageFixture(ctx,identityAnchorRecord{current:first},pending,m,op);err!=nil{t.Fatal(err)}
 if _,err=signWitnessFinalizeProof(wid,pending,op,m,[]byte("wrong bytes"),state,priv);err==nil{t.Fatal("signed wrong readback")}
 if _,err=signWitnessFinalizeProof(wid,pending,op,m,backup,sha256.Sum256([]byte("wrong state")),priv);err==nil{t.Fatal("signed wrong logical state")}
 proof:=mustWitnessFinalizeProof(t,wid,pending,op,m,backup,state,priv)
 raw,err:=witnessFinalizeMessage(wid,pending,op,m);if err!=nil{t.Fatal(err)}
 badKey:=proof;copy(badKey.signature[:],ed25519.Sign(other,raw))
 badSig:=proof;badSig.signature[0]^=1
 badManifest:=proof;badManifest.manifest.backupDigest[0]^=1
 wrongWitness:=mustWitnessFinalizeProof(t,sha256.Sum256([]byte("other witness")),pending,op,m,backup,state,priv)
 wrongOp:=op;wrongOp[0]^=1
 wrongOperation:=mustWitnessFinalizeProof(t,wid,pending,wrongOp,m,backup,state,priv)
 for _,tc:=range []struct{name string;proof witnessFinalizeProof}{
  {"missing",witnessFinalizeProof{}},{"wrong key",badKey},{"tampered signature",badSig},{"tampered manifest",badManifest},{"other witness",wrongWitness},{"other operation",wrongOperation},
 }{
  t.Run(tc.name,func(t *testing.T){
   if err:=store.finalizeFixture(ctx,pending,stable,op,tc.proof);!errors.Is(err,ErrWitnessStore){t.Fatal("invalid assertion accepted",err)}
   if got,e:=store.Read(ctx,dep);e!=nil||got!=pending{t.Fatal("invalid proof changed pending",e)}
  })
 }
 if err=store.finalizeFixture(ctx,pending,stable,op,proof);err!=nil{t.Fatal("valid assertion rejected",err)}
 if got,e:=store.Read(ctx,dep);e!=nil||got!=stable{t.Fatal("finalize readback",e)}
 if err=store.finalizeFixture(ctx,pending,stable,op,proof);!errors.Is(err,ErrWitnessConflict){t.Fatal("finalize replay accepted",err)}
}
