package capacity

import (
 "errors"
 "math"
 "sync"
 "testing"
 "time"
)

func lifecycleFixture(t *testing.T)(*Ledger,*time.Time,ReserveResult){
 t.Helper()
 c,now:=ledgerFixture()
 l,err:=newLedger(c,func()time.Time{return now})
 if err!=nil{t.Fatal(err)}
 res,err:=l.Reserve(ReserveRequest{"first","pool-a","mac-a",4})
 if err!=nil||res.Lifecycle.State!=Reserved||res.Lifecycle.Revision!=1{t.Fatal("initial lifecycle",err)}
 return l,&now,res
}

func terminalFixture(now time.Time)TerminalEvidence{
 return TerminalEvidence{ObservedAt:now,OwnershipVerified:true,LocalAbsentVerified:true,RemoteAbsentVerified:true,NoPendingStartVerified:true}
}

func advanceFixture(t *testing.T,l *Ledger,res Reservation,life Lifecycle,next ReservationState)Lifecycle{
 t.Helper()
 got,err:=l.AdvanceLifecycle(LifecycleUpdate{Reservation:res,ExpectedRevision:life.Revision,Next:next})
 if err!=nil||got.State!=next||got.Revision!=life.Revision+1{t.Fatal("transition",next,err)}
 return got
}

func TestLifecycleNormal(t *testing.T){
 l,now,res:=lifecycleFixture(t)
 life:=res.Lifecycle
 for _,next:=range []ReservationState{Provisioning,Ready,Busy,Cleaning}{
  life=advanceFixture(t,l,res.Reservation,life,next)
  if l.hosts["host-a"].Budget.Slots!=0{t.Fatal("premature credit")}
 }
 u:=LifecycleUpdate{res.Reservation,life.Revision,Released,terminalFixture(*now)}
 released,err:=l.AdvanceLifecycle(u)
 if err!=nil||released.State!=Released||released.Revision!=6{t.Fatal("release",err)}
 if l.hosts["host-a"].Budget.Slots!=4||l.agents["mac-a"].Budget.Slots!=4||
  l.pools["pool-a"].Remaining!=4||l.hosts["host-a"].Budget.Resources!=(Resources{8000,16384,65536}){
  t.Fatal("incorrect credit")
 }
 if _,err:=l.AdvanceLifecycle(u);!errors.Is(err,ErrLifecycleTransition){t.Fatal("double release")}
 if got,ok:=l.ReadLifecycle("first");!ok||got!=released{t.Fatal("historical state")}
 replay,err:=l.Reserve(res.Reservation.Request)
 if err!=nil||!replay.Replay||replay.Lifecycle!=released{t.Fatal("released tombstone lost")}
 if _,err:=l.Reserve(ReserveRequest{"new","pool-b","mac-b",4});err!=nil{t.Fatal("released capacity unavailable",err)}
}

func TestLifecycleTransitionMatrix(t *testing.T){
 states:=[]ReservationState{Reserved,Provisioning,Ready,Busy,Cleaning,Quarantined,Released,"unknown"}
 expected:=map[ReservationState][]ReservationState{
  Reserved:{Provisioning,Cleaning,Quarantined},
  Provisioning:{Ready,Cleaning,Quarantined},
  Ready:{Busy,Cleaning,Quarantined},
  Busy:{Cleaning,Quarantined},
  Cleaning:{Released,Quarantined},
  Quarantined:{Released},
 }
 for _,from:=range states{for _,to:=range states{
  want:=false;for _,x:=range expected[from]{if x==to{want=true}}
  if allowedLifecycleTransition(from,to)!=want{t.Fatalf("unexpected transition %s to %s",from,to)}
 }}
}

func TestLifecycleTerminalEvidence(t *testing.T){
 for _,name:=range []string{"valid","missing ownership","local present","remote present","pending start","zero time","future","before transition","stale","quarantine without review","quarantine reviewed","stale inventory not refreshed","wrong binding","stale revision","overflow"}{t.Run(name,func(t *testing.T){
  l,now,res:=lifecycleFixture(t)
  life:=res.Lifecycle
  if name=="quarantine without review"||name=="quarantine reviewed"{
   life=advanceFixture(t,l,res.Reservation,life,Quarantined)
  }else{life=advanceFixture(t,l,res.Reservation,life,Cleaning)}
  u:=LifecycleUpdate{res.Reservation,life.Revision,Released,terminalFixture(*now)}
  valid:=false
  switch name{
  case "valid":valid=true
  case "missing ownership":u.Terminal.OwnershipVerified=false
  case "local present":u.Terminal.LocalAbsentVerified=false
  case "remote present":u.Terminal.RemoteAbsentVerified=false
  case "pending start":u.Terminal.NoPendingStartVerified=false
  case "zero time":u.Terminal.ObservedAt=time.Time{}
  case "future":u.Terminal.ObservedAt=now.Add(time.Second)
  case "before transition":u.Terminal.ObservedAt=life.UpdatedAt.Add(-time.Nanosecond)
  case "stale":*now=now.Add(2*time.Minute)
  case "quarantine reviewed":u.Terminal.OperatorReviewed=true;valid=true
  case "stale inventory not refreshed":*now=now.Add(2*time.Minute);u.Terminal.ObservedAt=*now;valid=true
  case "wrong binding":u.Reservation.RepositoryID++
  case "stale revision":u.ExpectedRevision--
  case "overflow":
   // Deliberately corrupt only the private test accounting state.
   p:=l.pools["pool-a"];p.Remaining=math.MaxInt64;l.pools[p.ID]=p
  }
  beforeH,beforeA,beforeP:=l.hosts["host-a"],l.agents["mac-a"],l.pools["pool-a"]
  got,err:=l.AdvanceLifecycle(u)
  if (err==nil)!=valid{t.Fatal("unexpected release",err)}
  if !valid{
   if l.hosts["host-a"].Budget!=beforeH.Budget||l.agents["mac-a"].Budget!=beforeA.Budget||l.pools["pool-a"].Remaining!=beforeP.Remaining{t.Fatal("partial credit")}
   if current,_:=l.ReadLifecycle("first");current!=life{t.Fatal("state changed on denial")}
   return
  }
  if got.State!=Released||l.hosts["host-a"].Budget.Slots!=4{t.Fatal("release state or budget")}
  if name=="stale inventory not refreshed"{
   if _,err:=l.Reserve(ReserveRequest{"new","pool-a","mac-a",1});!errors.Is(err,ErrReservationUnavailable){t.Fatal("release refreshed stale inventory")}
  }
 })}
}

func TestLifecycleHoldAndRevision(t *testing.T){
 l,now,res:=lifecycleFixture(t)
 life:=advanceFixture(t,l,res.Reservation,res.Lifecycle,Provisioning)
 if _,err:=l.AdvanceLifecycle(LifecycleUpdate{res.Reservation,1,Quarantined,TerminalEvidence{}});!errors.Is(err,ErrLifecycleTransition){t.Fatal("stale revision")}
 if _,err:=l.AdvanceLifecycle(LifecycleUpdate{res.Reservation,life.Revision,Ready,terminalFixture(*now)});!errors.Is(err,ErrLifecycleTransition){t.Fatal("terminal evidence on nonterminal transition")}
 *now=now.Add(-time.Second)
 if _,err:=l.AdvanceLifecycle(LifecycleUpdate{res.Reservation,life.Revision,Ready,TerminalEvidence{}});!errors.Is(err,ErrLedgerInvalid){t.Fatal("clock regression")}
 *now=now.Add(time.Hour)
 life=advanceFixture(t,l,res.Reservation,life,Quarantined)
 if _,err:=l.AdvanceLifecycle(LifecycleUpdate{res.Reservation,life.Revision,Provisioning,TerminalEvidence{}});!errors.Is(err,ErrLifecycleTransition){t.Fatal("quarantine restart")}
 replay,err:=l.Reserve(res.Reservation.Request)
 if err!=nil||!replay.Replay||replay.Lifecycle!=life||l.hosts["host-a"].Budget.Slots!=0{t.Fatal("quarantine released or replay restarted")}
}

func TestLifecycleConcurrentRelease(t *testing.T){
 l,now,res:=lifecycleFixture(t)
 life:=advanceFixture(t,l,res.Reservation,res.Lifecycle,Cleaning)
 u:=LifecycleUpdate{res.Reservation,life.Revision,Released,terminalFixture(*now)}
 var wg sync.WaitGroup
 results:=make(chan error,32)
 for i:=0;i<32;i++{wg.Add(1);go func(){defer wg.Done();_,err:=l.AdvanceLifecycle(u);results<-err}()}
 wg.Wait();close(results)
 wins:=0
 for err:=range results{if err==nil{wins++}else if !errors.Is(err,ErrLifecycleTransition){t.Fatal(err)}}
 if wins!=1||l.hosts["host-a"].Budget.Slots!=4{t.Fatal("double credit or no winner")}
}

func TestLifecycleCreditArithmetic(t *testing.T){
 b:=Budget{Resources:Resources{math.MaxInt64-1,0,0},Slots:0}
 if _,ok:=creditReservation(b,Resources{2,1,1},1);ok{t.Fatal("addition overflow")}
 if _,ok:=creditReservation(Budget{},Resources{math.MaxInt64,1,1},2);ok{t.Fatal("multiplication overflow")}
 if got,ok:=creditReservation(Budget{},Resources{1,1,1},math.MaxInt64);!ok||got.Slots!=math.MaxInt64{t.Fatal("valid limit")}
}
