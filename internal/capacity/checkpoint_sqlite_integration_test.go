//go:build sqliteintegration && cgo

package capacity

import (
 "context"
 "database/sql"
 "errors"
 "net/url"
 "path/filepath"
 "runtime"
 "sync"
 "testing"
 "time"

 _ "github.com/mattn/go-sqlite3"
)

// Disposable fixture only. No production DB opener, runtime restore, or
// external credentials. Explicit DSN flags apply to every connection.
func openSQLiteIntegrationFixture(t *testing.T,path string)*sql.DB{
 t.Helper()
 p:=filepath.ToSlash(path)
 if runtime.GOOS=="windows"{p="/"+p}
 u:=url.URL{Scheme:"file",Path:p,RawQuery:"mode=rwc&_journal_mode=WAL&_synchronous=FULL&_busy_timeout=5000"}
 db,err:=sql.Open("sqlite3",u.String());if err!=nil{t.Fatal(err)}
 t.Cleanup(func(){_ = db.Close()})
 db.SetMaxOpenConns(1)
 ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second);defer cancel()
 if err:=db.PingContext(ctx);err!=nil{t.Fatal(err)}
 var journal string;var syncMode int;var timeout int;var version string
 if db.QueryRowContext(ctx,"PRAGMA journal_mode").Scan(&journal)!=nil||journal!="wal"||
  db.QueryRowContext(ctx,"PRAGMA synchronous").Scan(&syncMode)!=nil||syncMode!=2||
  db.QueryRowContext(ctx,"PRAGMA busy_timeout").Scan(&timeout)!=nil||timeout!=5000||
  db.QueryRowContext(ctx,"SELECT sqlite_version()").Scan(&version)!=nil||version==""{
  t.Fatal("SQLite fixture policy not verified")
 }
 t.Logf("SQLite engine %s; WAL/FULL; busy timeout %d ms",version,timeout)
 return db
}

func TestSQLiteDriverCheckpointIntegration(t *testing.T){
 ctx,cancel:=context.WithTimeout(context.Background(),45*time.Second);defer cancel()
 path:=filepath.Join(t.TempDir(),"checkpoint.db")
 db:=openSQLiteIntegrationFixture(t,path)
 store,err:=OpenSQLiteCheckpointStore(ctx,db);if err!=nil{t.Fatal(err)}
 l,now,res:=lifecycleFixture(t)
 c,err:=l.Checkpoint("generation-a");if err!=nil{t.Fatal(err)}
 if _,err:=store.Load(ctx);!errors.Is(err,ErrCheckpointStore){t.Fatal("empty DB accepted")}
 if n,err:=store.Save(ctx,0,c);err!=nil||n!=1{t.Fatal("initial CAS",err)}
 if _,err:=store.Save(ctx,0,c);!errors.Is(err,ErrCheckpointCAS){t.Fatal("duplicate initialization")}
 other:=c;other.Generation="other"
 if _,err:=store.Save(ctx,1,other);!errors.Is(err,ErrCheckpointCAS){t.Fatal("generation overwritten")}
 life:=advanceFixture(t,l,res.Reservation,res.Lifecycle,Cleaning)
 cleaning,err:=l.Checkpoint("generation-a");if err!=nil{t.Fatal(err)}
 if _,err:=l.AdvanceLifecycle(LifecycleUpdate{res.Reservation,life.Revision,Released,terminalFixture(*now)});err!=nil{t.Fatal(err)}
 c,err=l.Checkpoint("generation-a");if err!=nil{t.Fatal(err)}
 if _,err:=store.Save(ctx,1,c);!errors.Is(err,ErrCheckpointSuccessor){t.Fatal("skipped cleaning accepted",err)}
 deleted:=cleaning;deleted.Entries=nil
 if _,err:=store.Save(ctx,1,deleted);!errors.Is(err,ErrCheckpointSuccessor){t.Fatal("deleted reservation accepted",err)}
 if got,err:=store.Load(ctx);err!=nil||got.Revision!=1||got.Checkpoint.Entries[0].Lifecycle.State!=Reserved{t.Fatal("denial changed row",err)}
 if n,err:=store.Save(ctx,1,cleaning);err!=nil||n!=2{t.Fatal("cleaning revision update",err)}
 if n,err:=store.Save(ctx,2,c);err!=nil||n!=3{t.Fatal("release revision update",err)}
 if _,err:=store.Save(ctx,2,c);!errors.Is(err,ErrCheckpointCAS){t.Fatal("stale revision",err)}
 if _,err:=store.Save(ctx,3,cleaning);!errors.Is(err,ErrCheckpointSuccessor){t.Fatal("released tombstone resurrected",err)}
 if err:=db.Close();err!=nil{t.Fatal(err)}
 db=openSQLiteIntegrationFixture(t,path)
 store,err=OpenSQLiteCheckpointStore(ctx,db);if err!=nil{t.Fatal(err)}
 got,err:=store.Load(ctx)
 if err!=nil||got.Revision!=3||got.Checkpoint.Generation!="generation-a"||
  len(got.Checkpoint.Entries)!=1||got.Checkpoint.Entries[0].Lifecycle.State!=Released{
  t.Fatal("reopen lost checkpoint",err)
 }
 budget,err:=InspectCheckpoint(got.Checkpoint)
 if err!=nil||budget.Hosts[0].Budget.Slots!=4||budget.Pools[0].Remaining!=4{t.Fatal("reopen accounting",err)}
 cancelled,stop:=context.WithCancel(ctx);stop()
 if _,err:=store.Save(cancelled,3,c);!errors.Is(err,ErrCheckpointStore){t.Fatal("cancelled write")}
 if got,err:=store.Load(ctx);err!=nil||got.Revision!=3{t.Fatal("cancelled write altered DB",err)}
}

func TestSQLiteDriverConcurrentCAS(t *testing.T){
 ctx,cancel:=context.WithTimeout(context.Background(),45*time.Second);defer cancel()
 path:=filepath.Join(t.TempDir(),"concurrent.db")
 l,_,_:=lifecycleFixture(t)
 c,err:=l.Checkpoint("generation");if err!=nil{t.Fatal(err)}
 stores:=make([]*SQLiteCheckpointStore,4)
 for i:=range stores{
  stores[i],err=OpenSQLiteCheckpointStore(ctx,openSQLiteIntegrationFixture(t,path))
  if err!=nil{t.Fatal(err)}
 }
 if _,err:=stores[0].Save(ctx,0,c);err!=nil{t.Fatal(err)}
 var wg sync.WaitGroup
 outcomes:=make(chan error,len(stores))
 for _,s:=range stores{wg.Add(1);go func(s *SQLiteCheckpointStore){defer wg.Done();_,err:=s.Save(ctx,1,c);outcomes<-err}(s)}
 wg.Wait();close(outcomes)
 wins:=0
 for err:=range outcomes{if err==nil{wins++}else if !errors.Is(err,ErrCheckpointCAS){t.Fatal(err)}}
 if wins!=1{t.Fatal("not exactly one CAS winner")}
 if got,err:=stores[0].Load(ctx);err!=nil||got.Revision!=2{t.Fatal("wrong committed revision",err)}
}

func TestSQLiteDriverRejectsInvalidRows(t *testing.T){
 ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second);defer cancel()
 for _,name:=range []string{"schema constraint","bad JSON","generation mismatch"}{t.Run(name,func(t *testing.T){
  db:=openSQLiteIntegrationFixture(t,filepath.Join(t.TempDir(),"invalid.db"))
  s,err:=OpenSQLiteCheckpointStore(ctx,db);if err!=nil{t.Fatal(err)}
  l,_,_:=lifecycleFixture(t)
  c,err:=l.Checkpoint("generation");if err!=nil{t.Fatal(err)}
  if _,err:=s.Save(ctx,0,c);err!=nil{t.Fatal(err)}
  switch name{
  case "schema constraint":
   if _,err:=db.ExecContext(ctx,"UPDATE capacity_checkpoint_v1 SET revision=0 WHERE singleton=1");err==nil{t.Fatal("invalid revision accepted")}
   if got,err:=s.Load(ctx);err!=nil||got.Revision!=1{t.Fatal("valid row lost")}
   return
  case "bad JSON":
   if _,err:=db.ExecContext(ctx,"UPDATE capacity_checkpoint_v1 SET payload=? WHERE singleton=1",[]byte("{}"));err!=nil{t.Fatal(err)}
  case "generation mismatch":
   if _,err:=db.ExecContext(ctx,"UPDATE capacity_checkpoint_v1 SET generation='other' WHERE singleton=1");err!=nil{t.Fatal(err)}
  }
  if _,err:=s.Load(ctx);!errors.Is(err,ErrCheckpointStore){t.Fatal("invalid row accepted")}
 })}
}


func TestSQLiteDriverDurableLedger(t *testing.T){
 ctx,cancel:=context.WithTimeout(context.Background(),45*time.Second);defer cancel()
 path:=filepath.Join(t.TempDir(),"durable.db")
 db:=openSQLiteIntegrationFixture(t,path)
 store,err:=OpenSQLiteCheckpointStore(ctx,db);if err!=nil{t.Fatal(err)}
 config,now:=ledgerFixture()
 d,err:=newDurableLedger(ctx,store,config,"generation-durable",func()time.Time{return now})
 if err!=nil{t.Fatal(err)}
 r:=ReserveRequest{"first","pool-a","mac-a",4}
 got,err:=d.Reserve(ctx,r);if err!=nil||got.Replay{t.Fatal("durable reserve",err)}
 life,err:=d.AdvanceLifecycle(ctx,LifecycleUpdate{Reservation:got.Reservation,ExpectedRevision:1,Next:Cleaning})
 if err!=nil{t.Fatal(err)}
 life,err=d.AdvanceLifecycle(ctx,LifecycleUpdate{got.Reservation,life.Revision,Released,terminalFixture(now)})
 if err!=nil||life.State!=Released{t.Fatal("durable release",err)}
 if _,err:=d.Reserve(ctx,ReserveRequest{"second","pool-b","mac-b",1});err!=nil{t.Fatal(err)}
 cp,err:=d.CommittedCheckpoint(ctx)
 if err!=nil||cp.Revision!=5||len(cp.Checkpoint.Entries)!=2{t.Fatal("committed inspection",err)}
 if err:=db.Close();err!=nil{t.Fatal(err)}
 reopened:=openSQLiteIntegrationFixture(t,path)
 reopenedStore,err:=OpenSQLiteCheckpointStore(ctx,reopened);if err!=nil{t.Fatal(err)}
 persisted,err:=reopenedStore.Load(ctx)
 if err!=nil||persisted.Revision!=5||len(persisted.Checkpoint.Entries)!=2||
  persisted.Checkpoint.Entries[0].Lifecycle.State!=Released{t.Fatal("persistent checkpoint",err)}
 remaining,err:=InspectCheckpoint(persisted.Checkpoint)
 if err!=nil||remaining.Hosts[0].Budget.Slots!=3{t.Fatal("persistent accounting",err)}
 if other,err:=newDurableLedger(ctx,reopenedStore,config,"generation-durable",func()time.Time{return now});other!=nil||!errors.Is(err,ErrCheckpointCAS){t.Fatal("unsafe restart",err)}
 if result,err:=d.Reserve(ctx,r);result!=(ReserveResult{})||!errors.Is(err,ErrDurableHalted){t.Fatal("closed DB replay accepted",err)}
}

func TestSQLiteDriverDurableLedgerBoundPayload(t *testing.T){
 ctx,cancel:=context.WithTimeout(context.Background(),45*time.Second);defer cancel()
 db:=openSQLiteIntegrationFixture(t,filepath.Join(t.TempDir(),"bound.db"))
 store,err:=OpenSQLiteCheckpointStore(ctx,db);if err!=nil{t.Fatal(err)}
 config,now:=ledgerFixture()
 d,err:=newDurableLedger(ctx,store,config,"generation-bound",func()time.Time{return now});if err!=nil{t.Fatal(err)}
 if _,err:=d.Reserve(ctx,ReserveRequest{"first","pool-a","mac-a",1});err!=nil{t.Fatal(err)}
 cp,err:=store.Load(ctx);if err!=nil{t.Fatal(err)}
 // Alter an individually valid baseline at the same revision. Save
 // must bind to the acknowledged bytes, not merely accept the revision.
 cp.Checkpoint.Baseline.Hosts[0].Budget.Slots++
 raw,err:=EncodeCheckpoint(cp.Checkpoint);if err!=nil{t.Fatal(err)}
 if _,err:=db.ExecContext(ctx,"UPDATE capacity_checkpoint_v1 SET payload=? WHERE singleton=1",raw);err!=nil{t.Fatal(err)}
 result,err:=d.Reserve(ctx,ReserveRequest{"second","pool-a","mac-a",1})
 if result!=(ReserveResult{})||!errors.Is(err,ErrDurableHalted)||!errors.Is(err,ErrCheckpointCAS){t.Fatal("same revision replacement accepted",err)}
 if len(d.ledger.records)!=1||d.revision!=2{t.Fatal("unacknowledged state published")}
}


func TestSQLiteDriverRecoveryReadOnly(t *testing.T){
 ctx,cancel:=context.WithTimeout(context.Background(),45*time.Second);defer cancel()
 path:=filepath.Join(t.TempDir(),"recovery.db")
 db:=openSQLiteIntegrationFixture(t,path)
 config,now:=ledgerFixture()
 // Inspection must not implicitly initialize a missing schema.
 if report,err:=InspectSQLiteRecovery(ctx,db,"generation-recovery",now,nil);err==nil||report.AdmissionAllowed{t.Fatal("missing schema accepted",err)}
 var tables int
 if err:=db.QueryRowContext(ctx,"SELECT count(*) FROM sqlite_master WHERE type='table' AND name='capacity_checkpoint_v1'").Scan(&tables);err!=nil||tables!=0{t.Fatal("inspection created schema",err)}
 store,err:=OpenSQLiteCheckpointStore(ctx,db);if err!=nil{t.Fatal(err)}
 if _,err:=InspectSQLiteRecovery(ctx,db,"generation-recovery",now,nil);err==nil{t.Fatal("empty row accepted")}
 d,err:=newDurableLedger(ctx,store,config,"generation-recovery",func()time.Time{return now});if err!=nil{t.Fatal(err)}
 anchor,err:=d.CommittedCheckpoint(ctx);if err!=nil{t.Fatal(err)}
 if _,err:=d.Reserve(ctx,ReserveRequest{"first","pool-a","mac-a",1});err!=nil{t.Fatal(err)}
 persisted,err:=store.Load(ctx);if err!=nil{t.Fatal(err)}
 original,err:=EncodeCheckpoint(persisted.Checkpoint);if err!=nil{t.Fatal(err)}
 if err:=db.Close();err!=nil{t.Fatal(err)}
 p:=filepath.ToSlash(path)
 if runtime.GOOS=="windows"{p="/"+p}
 u:=url.URL{Scheme:"file",Path:p,RawQuery:"mode=ro&_busy_timeout=5000"}
 ro,err:=sql.Open("sqlite3",u.String());if err!=nil{t.Fatal(err)}
 defer ro.Close()
 report,err:=InspectSQLiteRecovery(ctx,ro,"generation-recovery",now,&anchor)
 if err!=nil||report.Relation!=RecoveryOneAhead||report.AdmissionAllowed||report.Revision!=2||
  len(report.Entries)!=1||report.Entries[0].Action!=RecoveryHold{t.Fatal("read-only recovery",report,err)}
 if _,err:=InspectSQLiteRecovery(ctx,ro,"other",now,nil);!errors.Is(err,ErrRecoveryUnverified){t.Fatal("generation mismatch",err)}
 stopped,stop:=context.WithCancel(ctx);stop()
 if _,err:=InspectSQLiteRecovery(stopped,ro,"generation-recovery",now,nil);err==nil{t.Fatal("cancelled recovery")}
 var raw []byte;var revision int64
 if err:=ro.QueryRowContext(ctx,"SELECT revision,payload FROM capacity_checkpoint_v1 WHERE singleton=1").Scan(&revision,&raw);err!=nil||
  revision!=2||string(raw)!=string(original){t.Fatal("inspection changed persisted row",err)}
 if _,err:=ro.ExecContext(ctx,"UPDATE capacity_checkpoint_v1 SET revision=revision+1");err==nil{t.Fatal("read-only fixture permits writes")}
}


func TestSQLiteDriverLifecycleReview(t *testing.T){
 ctx,cancel:=context.WithTimeout(context.Background(),45*time.Second);defer cancel()
 db:=openSQLiteIntegrationFixture(t,filepath.Join(t.TempDir(),"review.db"))
 store,err:=OpenSQLiteCheckpointStore(ctx,db);if err!=nil{t.Fatal(err)}
 config,now:=ledgerFixture()
 d,err:=newDurableLedger(ctx,store,config,"generation",func()time.Time{return now});if err!=nil{t.Fatal(err)}
 got,err:=d.Reserve(ctx,ReserveRequest{"first","pool-a","mac-a",2});if err!=nil{t.Fatal(err)}
 if _,err:=d.AdvanceLifecycle(ctx,LifecycleUpdate{Reservation:got.Reservation,ExpectedRevision:1,Next:Cleaning});err!=nil{t.Fatal(err)}
 cp,err:=store.Load(ctx);if err!=nil{t.Fatal(err)}
 raw,err:=EncodeCheckpoint(cp.Checkpoint);if err!=nil{t.Fatal(err)}
 _,_,_,round:=reviewFixture(t)
 ticket,err:=d.BeginLifecycleReview(ctx,round,"first");if err!=nil{t.Fatal(err)}
 receipt,err:=d.CompleteLifecycleReview(ctx,round,IndependentReview{ticket,"reviewer",now,true})
 if err!=nil||receipt.ReleaseAllowed||receipt.AdmissionAllowed||receipt.CleanupAllowed{t.Fatal("review",receipt,err)}
 after,err:=store.Load(ctx);if err!=nil{t.Fatal(err)}
 afterRaw,err:=EncodeCheckpoint(after.Checkpoint)
 if err!=nil||after.Revision!=cp.Revision||string(afterRaw)!=string(raw){t.Fatal("review wrote to database",err)}
 if _,err:=d.CompleteLifecycleReview(ctx,round,IndependentReview{ticket,"reviewer",now,true});!errors.Is(err,ErrReviewDenied){t.Fatal("replay accepted",err)}
}
