package capacity

import (
 "bytes"
 "context"
 "errors"
 "fmt"
 "sync"
 "testing"
 "time"
)

type fakeDurableStore struct{
 raw []byte
 revision int64
 mode string
 calls int
 beforeSave func()
}

func(s *fakeDurableStore)saveBound(ctx context.Context,expected int64,c Checkpoint,prior []byte)(int64,error){
 s.calls++
 if s.beforeSave!=nil{s.beforeSave()}
 if s.mode=="before"{return 0,ErrCheckpointStore}
 if ctx.Err()!=nil{return 0,ctx.Err()}
 if s.revision!=expected || expected>0&&!bytes.Equal(s.raw,prior){return 0,ErrCheckpointCAS}
 raw,err:=EncodeCheckpoint(c);if err!=nil{return 0,err}
 if expected>0{
  old,err:=DecodeCheckpoint(s.raw);if err!=nil{return 0,err}
  if err:=validateCheckpointSuccessor(old,c);err!=nil{return 0,err}
 }
 s.raw=raw;s.revision++
 if s.mode=="after"{return 0,ErrCheckpointStore}
 if s.mode=="wrong revision"{return s.revision+1,nil}
 return s.revision,nil
}

func(s *fakeDurableStore)Load(ctx context.Context)(StoredCheckpoint,error){
 if s.mode=="read error"{return StoredCheckpoint{},ErrCheckpointStore}
 if ctx.Err()!=nil{return StoredCheckpoint{},ctx.Err()}
 c,err:=DecodeCheckpoint(s.raw);if err!=nil{return StoredCheckpoint{},err}
 return StoredCheckpoint{Revision:s.revision,Checkpoint:c},nil
}

func durableFixture(t *testing.T)(*DurableLedger,*fakeDurableStore,*time.Time){
 t.Helper()
 c,now:=ledgerFixture();s:=&fakeDurableStore{}
 d,err:=newDurableLedger(context.Background(),s,c,"generation",func()time.Time{return now})
 if err!=nil||s.revision!=1{t.Fatal("initial checkpoint",err)}
 return d,s,&now
}

func TestDurableLedgerPublication(t *testing.T){
 ctx:=context.Background();d,s,now:=durableFixture(t)
 r:=ReserveRequest{"first","pool-a","mac-a",4}
 s.beforeSave=func(){if len(d.ledger.records)!=0||d.ledger.hosts["host-a"].Budget.Slots!=4{t.Fatal("published before commit")}}
 got,err:=d.Reserve(ctx,r);if err!=nil||got.Replay||s.revision!=2{t.Fatal("reserve",err)}
 s.beforeSave=nil
 replay,err:=d.Reserve(ctx,r);if err!=nil||!replay.Replay||s.revision!=2||s.calls!=2{t.Fatal("replay wrote",err)}
 if _,err:=d.Reserve(ctx,ReserveRequest{"second","pool-b","mac-b",1});!errors.Is(err,ErrReservationUnavailable)||s.calls!=2{t.Fatal("oversubscription",err)}
 life,err:=d.AdvanceLifecycle(ctx,LifecycleUpdate{Reservation:got.Reservation,ExpectedRevision:1,Next:Cleaning});if err!=nil||s.revision!=3{t.Fatal("cleaning",err)}
 if _,err:=d.AdvanceLifecycle(ctx,LifecycleUpdate{Reservation:got.Reservation,ExpectedRevision:life.Revision,Next:Released});!errors.Is(err,ErrTerminalEvidence)||s.revision!=3{t.Fatal("unverified release",err)}
 s.beforeSave=func(){if d.ledger.hosts["host-a"].Budget.Slots!=0||d.ledger.lifecycles["first"].State!=Cleaning{t.Fatal("credited before commit")}}
 life,err=d.AdvanceLifecycle(ctx,LifecycleUpdate{got.Reservation,life.Revision,Released,terminalFixture(*now)});if err!=nil||life.State!=Released||s.revision!=4{t.Fatal("release",err)}
 s.beforeSave=nil
 cp,err:=d.CommittedCheckpoint(ctx);if err!=nil||cp.Revision!=4||cp.Checkpoint.Entries[0].Lifecycle.State!=Released{t.Fatal("inspection",err)}
 cp.Checkpoint.Entries[0].Reservation.Request.ID="tampered"
 if _,err:=d.Reserve(ctx,ReserveRequest{"second","pool-b","mac-b",4});err!=nil||s.revision!=5{t.Fatal("credited capacity unavailable",err)}
}

func TestDurableLedgerFaults(t *testing.T){
 ctx:=context.Background()
 for _,mode:=range []string{"before","after","wrong revision","same revision changed payload","read error","cancel during save"}{t.Run(mode,func(t *testing.T){
  d,s,_:=durableFixture(t)
  r:=ReserveRequest{"first","pool-a","mac-a",1}
  got,err:=d.Reserve(ctx,r);if err!=nil{t.Fatal(err)}
  if mode=="same revision changed payload"{
   cp,err:=DecodeCheckpoint(s.raw);if err!=nil{t.Fatal(err)}
   cp.Entries[0].Reservation.Request.ID="other"
   s.raw,err=EncodeCheckpoint(cp);if err!=nil{t.Fatal(err)}
  }
  opctx:=ctx
  if mode=="cancel during save"{
   c,cancel:=context.WithCancel(ctx);defer cancel();opctx=c;s.beforeSave=cancel
  }else{s.mode=mode}
  var failed ReserveResult
  if mode=="read error"{failed,err=d.Reserve(opctx,r)}else{failed,err=d.Reserve(opctx,ReserveRequest{"second","pool-a","mac-a",1})}
  if !errors.Is(err,ErrDurableHalted)||failed!=(ReserveResult{}){t.Fatal("unsafe success",err)}
  if len(d.ledger.records)!=1||d.ledger.hosts["host-a"].Budget.Slots!=3||d.revision!=2{t.Fatal("failed publication changed memory")}
  wantRevision:=int64(2)
  if mode=="after"||mode=="wrong revision"{wantRevision=3}
  if s.revision!=wantRevision{t.Fatal("fault injection did not exercise expected durable outcome")}
  calls:=s.calls;s.mode="";s.beforeSave=nil
  if _,err:=d.Reserve(ctx,r);!errors.Is(err,ErrDurableHalted){t.Fatal("halted replay",err)}
  if _,err:=d.AdvanceLifecycle(ctx,LifecycleUpdate{Reservation:got.Reservation,ExpectedRevision:1,Next:Cleaning});!errors.Is(err,ErrDurableHalted){t.Fatal("halted mutation",err)}
  if _,err:=d.CommittedCheckpoint(ctx);!errors.Is(err,ErrDurableHalted)||s.calls!=calls{t.Fatal("halted access",err)}
 })}
}

func TestDurableLedgerReleaseFailure(t *testing.T){
 ctx:=context.Background()
 for _,mode:=range []string{"before","after"}{t.Run(mode,func(t *testing.T){
  d,s,now:=durableFixture(t)
  got,err:=d.Reserve(ctx,ReserveRequest{"first","pool-a","mac-a",4});if err!=nil{t.Fatal(err)}
  life,err:=d.AdvanceLifecycle(ctx,LifecycleUpdate{Reservation:got.Reservation,ExpectedRevision:1,Next:Cleaning});if err!=nil{t.Fatal(err)}
  s.mode=mode
  life,err=d.AdvanceLifecycle(ctx,LifecycleUpdate{got.Reservation,life.Revision,Released,terminalFixture(*now)})
  if !errors.Is(err,ErrDurableHalted)||life!=(Lifecycle{})||d.ledger.hosts["host-a"].Budget.Slots!=0||d.ledger.lifecycles["first"].State!=Cleaning{t.Fatal("ambiguous release credited",err)}
  wantRevision:=int64(3);if mode=="after"{wantRevision=4}
  if s.revision!=wantRevision{t.Fatal("fault injection did not exercise expected durable release outcome")}
  if _,err:=d.Reserve(ctx,ReserveRequest{"second","pool-b","mac-b",1});!errors.Is(err,ErrDurableHalted){t.Fatal("admission after ambiguous release",err)}
 })}
}

func TestDurableLedgerConcurrent(t *testing.T){
 d,s,_:=durableFixture(t);ctx:=context.Background()
 var wg sync.WaitGroup;out:=make(chan error,32)
 for i:=0;i<32;i++{wg.Add(1);go func(i int){defer wg.Done();_,err:=d.Reserve(ctx,ReserveRequest{fmt.Sprintf("id-%d",i),"pool-a","mac-a",1});out<-err}(i)}
 wg.Wait();close(out);wins:=0
 for err:=range out{if err==nil{wins++}else if !errors.Is(err,ErrReservationUnavailable){t.Fatal(err)}}
 if wins!=4||s.revision!=5||len(d.ledger.records)!=4{t.Fatal("concurrent accounting mismatch")}
}

func TestDurableLedgerInitializationAndClock(t *testing.T){
 ctx:=context.Background();d,s,now:=durableFixture(t);c,_:=ledgerFixture()
 if other,err:=newDurableLedger(ctx,s,c,"generation",func()time.Time{return *now});other!=nil||!errors.Is(err,ErrCheckpointCAS){t.Fatal("existing generation adopted",err)}
 cancelled,cancel:=context.WithCancel(ctx);cancel()
 if _,err:=d.Reserve(cancelled,ReserveRequest{"first","pool-a","mac-a",1});!errors.Is(err,context.Canceled){t.Fatal("cancelled admission",err)}
 *now=now.Add(time.Hour)
 if _,err:=d.Reserve(ctx,ReserveRequest{"stale","pool-a","mac-a",1});!errors.Is(err,ErrReservationUnavailable){t.Fatal("stale admission",err)}
 *now=now.Add(-time.Hour)
 if _,err:=d.Reserve(ctx,ReserveRequest{"back","pool-a","mac-a",1});!errors.Is(err,ErrLedgerInvalid){t.Fatal("clock regression after rejected candidate",err)}
 if s.revision!=1||len(d.ledger.records)!=0{t.Fatal("rejected candidates published")}
}
