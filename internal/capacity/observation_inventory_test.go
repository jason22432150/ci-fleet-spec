package capacity

import (
 "context"
 "errors"
 "testing"
 "time"
)

func inventoryFixture(t *testing.T)(StoredCheckpoint,time.Time,ObservationRound){
 t.Helper()
 cp,now,b:=reconcileFixture(t,Cleaning)
 o:=b.Observations[0]
 o.Local=RunnerObservation{};o.Remote=RunnerObservation{}
 round:=ObservationRound{Generation:b.Generation,PayloadSHA256:b.PayloadSHA256,Revision:b.Revision,
  RoundID:"round-a",StartedAt:now,FinishedAt:now,Metadata:[]ObservationMetadata{{o,now}}}
 for _,scope:=range []InventoryScope{{Source:InventoryLocal,HostID:o.HostID},{Source:InventoryRemote,RepositoryID:o.RepositoryID}}{
  round.Inventories=append(round.Inventories,ScopedInventory{Scope:scope,RoundID:round.RoundID,CollectorID:"collector",Verified:true,Complete:true,
   Pages:[]InventoryPage{{Index:1,Last:true,ObservedAt:now}}})
 }
 return cp,now,round
}

func inventoryRunner(o ReconcileObservation,id string,remoteID int64,local bool)InventoryRunner{
 r:=InventoryRunner{InstanceID:id,ReservationID:o.ReservationID,HostID:o.HostID,AgentID:o.AgentID,PoolID:o.PoolID,
  RepositoryID:o.RepositoryID,LifecycleRevision:o.LifecycleRevision,RemoteRunnerID:remoteID}
 if local{r.ProcessIdentity="boot-process-"+id}
 return r
}

func inventorySet(inv *ScopedInventory,now time.Time,runners ...InventoryRunner){
 inv.Total=len(runners)
 inv.Pages=[]InventoryPage{{Index:1,Last:true,ObservedAt:now,Runners:runners}}
}

func TestObservationInventoryPolicy(t *testing.T){
 for _,name:=range []string{"empty","matched","busy","local only","remote only","equal counts different IDs","remote registration missing","two pages","excess"}{t.Run(name,func(t *testing.T){
  cp,now,round:=inventoryFixture(t)
  o:=round.Metadata[0].Observation
  l:=inventoryRunner(o,"one",10,true);r:=inventoryRunner(o,"one",10,false)
  want:=ReconcileTerminalReview
  switch name{
  case "matched":inventorySet(&round.Inventories[0],now,l);inventorySet(&round.Inventories[1],now,r);want=ReconcilePresent
  case "busy":l.Busy=true;inventorySet(&round.Inventories[0],now,l);inventorySet(&round.Inventories[1],now,r);want=ReconcileBusy
  case "local only":inventorySet(&round.Inventories[0],now,l);want=ReconcileConflict
  case "remote only":inventorySet(&round.Inventories[1],now,r);want=ReconcileConflict
  case "equal counts different IDs":r.InstanceID="two";r.RemoteRunnerID=11;inventorySet(&round.Inventories[0],now,l);inventorySet(&round.Inventories[1],now,r);want=ReconcileConflict
  case "remote registration missing":l.RemoteRunnerID=0;inventorySet(&round.Inventories[0],now,l);inventorySet(&round.Inventories[1],now,r);want=ReconcileConflict
  case "two pages":
   round.Inventories[0].Total=2
   round.Inventories[0].Pages=[]InventoryPage{{Index:1,ObservedAt:now,Runners:[]InventoryRunner{l}},
    {Index:2,Last:true,ObservedAt:now,Runners:[]InventoryRunner{inventoryRunner(o,"two",11,true)}}}
   inventorySet(&round.Inventories[1],now,r,inventoryRunner(o,"two",11,false));want=ReconcilePresent
  case "excess":
   inventorySet(&round.Inventories[0],now,l,inventoryRunner(o,"two",11,true),inventoryRunner(o,"three",12,true))
   inventorySet(&round.Inventories[1],now,r,inventoryRunner(o,"two",11,false),inventoryRunner(o,"three",12,false));want=ReconcileConflict
  }
  got,err:=InspectObservationRound(cp,"generation",now,&cp,round)
  if err!=nil||len(got.Entries)!=1||got.Entries[0].Disposition!=want||got.AdmissionAllowed||got.ReleaseAllowed||got.CleanupAllowed{t.Fatal("unexpected policy",got,err)}
 })}
}

func TestObservationInventoryRejects(t *testing.T){
 for _,name:=range []string{"generation","digest","revision","round identity","future round","expired round","metadata missing","metadata counts","metadata binding","metadata timestamp","fence late","fence absent time","scope missing","scope duplicate","unknown scope","collector missing","unverified","incomplete","wrong round","page missing","page index","page last","page time","total mismatch","empty intermediate page","oversized total","orphan","wrong host","wrong agent","wrong pool","wrong repository","wrong lifecycle","duplicate instance","duplicate process","duplicate remote ID","remote ID absent","remote process","cross source ID collision"}{t.Run(name,func(t *testing.T){
  cp,now,round:=inventoryFixture(t)
  m:=&round.Metadata[0];o:=m.Observation
  inv:=&round.Inventories[0];remote:=&round.Inventories[1]
  l:=inventoryRunner(o,"one",10,true);r:=inventoryRunner(o,"one",10,false)
  switch name{
  case "generation":round.Generation="other"
  case "digest":round.PayloadSHA256="other"
  case "revision":round.Revision++
  case "round identity":round.RoundID=""
  case "future round":round.FinishedAt=now.Add(time.Second)
  case "expired round":now=now.Add(cp.Checkpoint.Baseline.MaxAge+time.Second)
  case "metadata missing":round.Metadata=nil
  case "metadata counts":m.Observation.Local.Present=1
  case "metadata binding":m.Observation.AgentID="other"
  case "metadata timestamp":m.Observation.Host.ObservedAt=now.Add(-time.Second)
  case "fence late":m.FenceSince=now.Add(time.Second)
  case "fence absent time":m.FenceSince=time.Time{}
  case "scope missing":round.Inventories=round.Inventories[:1]
  case "scope duplicate":round.Inventories[1]=round.Inventories[0]
  case "unknown scope":inv.Scope.HostID="other"
  case "collector missing":inv.CollectorID=""
  case "unverified":inv.Verified=false
  case "incomplete":inv.Complete=false
  case "wrong round":inv.RoundID="other"
  case "page missing":inv.Pages=nil
  case "page index":inv.Pages[0].Index=2
  case "page last":inv.Pages[0].Last=false
  case "page time":inv.Pages[0].ObservedAt=now.Add(-time.Second)
  case "total mismatch":inv.Total=1
  case "empty intermediate page":inv.Pages[0].Last=false;inv.Pages=append(inv.Pages,InventoryPage{Index:2,Last:true,ObservedAt:now})
  case "oversized total":inv.Total=maxObservationItems+1
  case "orphan":l.ReservationID="unknown";inventorySet(inv,now,l)
  case "wrong host":l.HostID="other";inventorySet(inv,now,l)
  case "wrong agent":l.AgentID="other";inventorySet(inv,now,l)
  case "wrong pool":l.PoolID="other";inventorySet(inv,now,l)
  case "wrong repository":l.RepositoryID++;inventorySet(inv,now,l)
  case "wrong lifecycle":l.LifecycleRevision++;inventorySet(inv,now,l)
  case "duplicate instance":other:=l;other.ProcessIdentity="different";other.RemoteRunnerID=11;inventorySet(inv,now,l,other)
  case "duplicate process":other:=l;other.InstanceID="two";other.RemoteRunnerID=11;inventorySet(inv,now,l,other)
  case "duplicate remote ID":other:=r;other.InstanceID="two";inventorySet(remote,now,r,other)
  case "remote ID absent":r.RemoteRunnerID=0;inventorySet(remote,now,r)
  case "remote process":r.ProcessIdentity="invalid";inventorySet(remote,now,r)
  case "cross source ID collision":r.InstanceID="two";inventorySet(inv,now,l);inventorySet(remote,now,r)
  }
  got,err:=InspectObservationRound(cp,"generation",now,&cp,round)
  if !errors.Is(err,ErrObservationInventory)||len(got.Entries)!=0||got.AdmissionAllowed||got.ReleaseAllowed||got.CleanupAllowed{t.Fatal("invalid inventory accepted",got,err)}
 })}
}

func TestObservationInventoryCrossHost(t *testing.T){
 ctx:=context.Background();c,now:=ledgerFixture()
 h:=c.Hosts[0];h.ID="host-b";c.Hosts=append(c.Hosts,h);c.Agents[1].HostID=h.ID
 // A third host has no reservation but must still be inventoried.
 h.ID="host-c";c.Hosts=append(c.Hosts,h)
 s:=&fakeDurableStore{}
 d,err:=newDurableLedger(ctx,s,c,"generation",func()time.Time{return now});if err!=nil{t.Fatal(err)}
 for _,q:=range []ReserveRequest{{"a","pool-a","mac-a",1},{"b","pool-b","mac-b",1}}{
  r,err:=d.Reserve(ctx,q);if err!=nil{t.Fatal(err)}
  if _,err:=d.AdvanceLifecycle(ctx,LifecycleUpdate{Reservation:r.Reservation,ExpectedRevision:1,Next:Cleaning});err!=nil{t.Fatal(err)}
 }
 cp,err:=s.Load(ctx);if err!=nil{t.Fatal(err)}
 recovery,err:=InspectRecovery(cp,"generation",now,&cp);if err!=nil{t.Fatal(err)}
 round:=ObservationRound{Generation:recovery.Generation,Revision:recovery.Revision,PayloadSHA256:recovery.PayloadSHA256,
 RoundID:"round",StartedAt:now,FinishedAt:now}
 for _,e:=range recovery.Entries{
  r:=e.Reservation
  o:=ReconcileObservation{ReservationID:r.Request.ID,HostID:r.HostID,AgentID:r.Request.AgentID,PoolID:r.Request.PoolID,
   RepositoryID:r.RepositoryID,Count:r.Request.Count,LifecycleRevision:e.Lifecycle.Revision,
   Host:NodeObservation{now,true,true},Agent:NodeObservation{now,true,true},
   Start:StartObservation{ObservedAt:now,Verified:true,Complete:true,FenceVerified:true}}
  round.Metadata=append(round.Metadata,ObservationMetadata{o,now})
 }
 for _,scope:=range []InventoryScope{{Source:InventoryLocal,HostID:"host-a"},{Source:InventoryLocal,HostID:"host-b"},{Source:InventoryLocal,HostID:"host-c"},{Source:InventoryRemote,RepositoryID:recovery.Entries[0].Reservation.RepositoryID}}{
  round.Inventories=append(round.Inventories,ScopedInventory{Scope:scope,RoundID:round.RoundID,CollectorID:"collector",Verified:true,Complete:true,
   Pages:[]InventoryPage{{Index:1,Last:true,ObservedAt:now}}})
 }
 got,err:=InspectObservationRound(cp,"generation",now,&cp,round)
 if err!=nil||len(got.Entries)!=2||got.Entries[0].Disposition!=ReconcileTerminalReview||got.Entries[1].Disposition!=ReconcileTerminalReview{t.Fatal("valid two host round",got,err)}
 missing:=round;missing.Inventories=append([]ScopedInventory(nil),round.Inventories[:2]...);missing.Inventories=append(missing.Inventories,round.Inventories[3])
 if _,err:=InspectObservationRound(cp,"generation",now,&cp,missing);!errors.Is(err,ErrObservationInventory){t.Fatal("idle host omitted",err)}
 a:=inventoryRunner(round.Metadata[0].Observation,"same",10,true)
 b:=inventoryRunner(round.Metadata[1].Observation,"same",11,true)
 inventorySet(&round.Inventories[0],now,a);inventorySet(&round.Inventories[1],now,b)
 if _,err:=InspectObservationRound(cp,"generation",now,&cp,round);!errors.Is(err,ErrObservationInventory){t.Fatal("cross host duplicate instance",err)}
 b.InstanceID="different";b.RemoteRunnerID=10;inventorySet(&round.Inventories[1],now,b)
 if _,err:=InspectObservationRound(cp,"generation",now,&cp,round);!errors.Is(err,ErrObservationInventory){t.Fatal("cross host duplicate remote ID",err)}
 inventorySet(&round.Inventories[1],now)
 wrong:=inventoryRunner(round.Metadata[1].Observation,"same",10,false)
 inventorySet(&round.Inventories[3],now,wrong)
 if _,err:=InspectObservationRound(cp,"generation",now,&cp,round);!errors.Is(err,ErrObservationInventory){t.Fatal("cross reservation binding accepted",err)}
}
