package capacity

import (
 "context"
 "errors"
 "testing"
 "time"
)

func reconcileFixture(t *testing.T,state ReservationState)(StoredCheckpoint,time.Time,ReconcileBatch){
 t.Helper()
 ctx:=context.Background()
 d,s,now:=durableFixture(t)
 got,err:=d.Reserve(ctx,ReserveRequest{"first","pool-a","mac-a",2});if err!=nil{t.Fatal(err)}
 life:=got.Lifecycle
 advance:=func(next ReservationState,e TerminalEvidence){
  t.Helper()
  life,err=d.AdvanceLifecycle(ctx,LifecycleUpdate{got.Reservation,life.Revision,next,e});if err!=nil{t.Fatal(err)}
 }
 switch state{
 case Reserved:
 case Provisioning:advance(Provisioning,TerminalEvidence{})
 case Ready:advance(Provisioning,TerminalEvidence{});advance(Ready,TerminalEvidence{})
 case Busy:advance(Provisioning,TerminalEvidence{});advance(Ready,TerminalEvidence{});advance(Busy,TerminalEvidence{})
 case Cleaning:advance(Cleaning,TerminalEvidence{})
 case Quarantined:advance(Quarantined,TerminalEvidence{})
 case Released:advance(Cleaning,TerminalEvidence{});advance(Released,terminalFixture(*now))
 default:t.Fatal("invalid fixture state")
 }
 cp,err:=s.Load(ctx);if err!=nil{t.Fatal(err)}
 report,err:=InspectRecovery(cp,"generation",*now,&cp);if err!=nil{t.Fatal(err)}
 r:=got.Reservation
 o:=ReconcileObservation{ReservationID:r.Request.ID,HostID:r.HostID,AgentID:r.Request.AgentID,PoolID:r.Request.PoolID,
 RepositoryID:r.RepositoryID,Count:r.Request.Count,LifecycleRevision:life.Revision,
 Host:NodeObservation{*now,true,true},Agent:NodeObservation{*now,true,true},
 Local:RunnerObservation{ObservedAt:*now,Verified:true,Complete:true},
 Remote:RunnerObservation{ObservedAt:*now,Verified:true,Complete:true},
 Start:StartObservation{ObservedAt:*now,Verified:true,Complete:true,FenceVerified:true}}
 return cp,*now,ReconcileBatch{report.Generation,report.PayloadSHA256,report.Revision,[]ReconcileObservation{o}}
}

func TestReconciliationPolicy(t *testing.T){
 for _,tc:=range []struct{
 name string; state ReservationState; edit func(*ReconcileObservation,time.Time); unanchored bool; want ReconcileDisposition; reason ReconcileReason
 }{
 {"reserved absent",Reserved,nil,false,ReconcileHold,ReasonState},
 {"provisioning absent",Provisioning,nil,false,ReconcileHold,ReasonState},
 {"ready absent",Ready,nil,false,ReconcileHold,ReasonState},
 {"busy history absent",Busy,nil,false,ReconcileHold,ReasonState},
 {"cleaning complete",Cleaning,nil,false,ReconcileTerminalReview,ReasonReview},
 {"quarantine",Quarantined,nil,false,ReconcileQuarantined,ReasonOperator},
 {"quarantine reviewed",Quarantined,func(o *ReconcileObservation,_ time.Time){o.OperatorReviewed=true},false,ReconcileTerminalReview,ReasonReview},
 {"released absent",Released,nil,false,ReconcileTombstoneReview,ReasonReview},
 {"released runner present",Released,func(o *ReconcileObservation,_ time.Time){o.Local.Present=1},false,ReconcileConflict,ReasonMismatch},
 {"released pending",Released,func(o *ReconcileObservation,_ time.Time){o.Start.Pending=1},false,ReconcileConflict,ReasonMismatch},
 {"host offline",Cleaning,func(o *ReconcileObservation,_ time.Time){o.Host.Available=false},false,ReconcileHold,ReasonOffline},
 {"agent offline",Cleaning,func(o *ReconcileObservation,_ time.Time){o.Agent.Available=false},false,ReconcileHold,ReasonOffline},
 {"host unverified",Cleaning,func(o *ReconcileObservation,_ time.Time){o.Host.Verified=false},false,ReconcileHold,ReasonUntrusted},
 {"remote incomplete",Cleaning,func(o *ReconcileObservation,_ time.Time){o.Remote.Complete=false},false,ReconcileHold,ReasonUntrusted},
 {"local incomplete",Cleaning,func(o *ReconcileObservation,_ time.Time){o.Local.Complete=false},false,ReconcileHold,ReasonUntrusted},
 {"start incomplete",Cleaning,func(o *ReconcileObservation,_ time.Time){o.Start.Complete=false},false,ReconcileHold,ReasonUntrusted},
 {"old heartbeat",Cleaning,func(o *ReconcileObservation,n time.Time){o.Agent.ObservedAt=n.Add(-time.Second)},false,ReconcileHold,ReasonStale},
 {"future remote",Cleaning,func(o *ReconcileObservation,n time.Time){o.Remote.ObservedAt=n.Add(time.Second)},false,ReconcileHold,ReasonStale},
 {"zero local time",Cleaning,func(o *ReconcileObservation,_ time.Time){o.Local.ObservedAt=time.Time{}},false,ReconcileHold,ReasonStale},
 {"local busy",Cleaning,func(o *ReconcileObservation,_ time.Time){o.Local.Present=1;o.Local.Busy=1},false,ReconcileBusy,ReasonBusy},
 {"remote busy",Cleaning,func(o *ReconcileObservation,_ time.Time){o.Remote.Present=1;o.Remote.Busy=1},false,ReconcileBusy,ReasonBusy},
 {"both present",Cleaning,func(o *ReconcileObservation,_ time.Time){o.Local.Present=1;o.Remote.Present=1},false,ReconcilePresent,ReasonPresent},
 {"local remote mismatch",Cleaning,func(o *ReconcileObservation,_ time.Time){o.Local.Present=1},false,ReconcileConflict,ReasonMismatch},
 {"pending start",Cleaning,func(o *ReconcileObservation,_ time.Time){o.Start.Pending=1},false,ReconcilePending,ReasonPending},
 {"unfenced start",Cleaning,func(o *ReconcileObservation,_ time.Time){o.Start.FenceVerified=false},false,ReconcileHold,ReasonUnfenced},
 {"unanchored",Cleaning,nil,true,ReconcileHold,ReasonAnchor},
 {"excess instances",Cleaning,func(o *ReconcileObservation,_ time.Time){o.Local.Present=3;o.Remote.Present=3},false,ReconcileConflict,ReasonMismatch},
 }{t.Run(tc.name,func(t *testing.T){
  cp,now,b:=reconcileFixture(t,tc.state)
  if tc.edit!=nil{tc.edit(&b.Observations[0],now)}
  anchor:=&cp;if tc.unanchored{anchor=nil}
  got,err:=InspectReconciliation(cp,"generation",now,anchor,b)
  if err!=nil||len(got.Entries)!=1||got.AdmissionAllowed||got.ReleaseAllowed||got.CleanupAllowed||
   got.Entries[0].Disposition!=tc.want||got.Entries[0].Reason!=tc.reason{t.Fatal("unexpected review",got,err)}
 })}
}

func TestReconciliationBinding(t *testing.T){
 for _,name:=range []string{"generation","digest","revision","unknown id","wrong host","wrong agent","wrong pool","wrong repository","wrong count","wrong lifecycle revision","negative count","busy exceeds present","duplicate"}{t.Run(name,func(t *testing.T){
  cp,now,b:=reconcileFixture(t,Cleaning);o:=&b.Observations[0]
  switch name{
  case "generation":b.Generation="other"
  case "digest":b.PayloadSHA256="other"
  case "revision":b.Revision++
  case "unknown id":o.ReservationID="unknown"
  case "wrong host":o.HostID="other"
  case "wrong agent":o.AgentID="other"
  case "wrong pool":o.PoolID="other"
  case "wrong repository":o.RepositoryID++
  case "wrong count":o.Count++
  case "wrong lifecycle revision":o.LifecycleRevision++
  case "negative count":o.Start.Pending=-1
  case "busy exceeds present":o.Remote.Busy=1
  case "duplicate":b.Observations=append(b.Observations,*o)
  }
  got,err:=InspectReconciliation(cp,"generation",now,&cp,b)
  if !errors.Is(err,ErrReconciliationUnverified)||got.AdmissionAllowed||got.ReleaseAllowed||got.CleanupAllowed||len(got.Entries)!=0{t.Fatal("invalid binding accepted",got,err)}
 })}
}

func TestReconciliationMultipleHosts(t *testing.T){
 ctx:=context.Background();c,now:=ledgerFixture()
 h:=c.Hosts[0];h.ID="host-b";c.Hosts=append(c.Hosts,h)
 c.Agents[1].HostID=h.ID
 s:=&fakeDurableStore{}
 d,err:=newDurableLedger(ctx,s,c,"generation",func()time.Time{return now});if err!=nil{t.Fatal(err)}
 for _,r:=range []ReserveRequest{{"z","pool-a","mac-a",1},{"a","pool-b","mac-b",1}}{
  if _,err:=d.Reserve(ctx,r);err!=nil{t.Fatal(err)}
 }
 cp,err:=s.Load(ctx);if err!=nil{t.Fatal(err)}
 report,err:=InspectRecovery(cp,"generation",now,&cp);if err!=nil{t.Fatal(err)}
 b:=ReconcileBatch{report.Generation,report.PayloadSHA256,report.Revision,nil}
 for _,e:=range report.Entries{
  r:=e.Reservation
  if r.Request.ID=="a"{continue}
  b.Observations=append(b.Observations,ReconcileObservation{ReservationID:r.Request.ID,HostID:r.HostID,AgentID:r.Request.AgentID,PoolID:r.Request.PoolID,RepositoryID:r.RepositoryID,Count:r.Request.Count,LifecycleRevision:e.Lifecycle.Revision})
 }
 got,err:=InspectReconciliation(cp,"generation",now,&cp,b)
 if err!=nil||len(got.Entries)!=2||got.Entries[0].ReservationID!="a"||got.Entries[0].HostID!="host-b"||
 got.Entries[0].Reason!=ReasonMissing||got.Entries[1].Reason!=ReasonUntrusted||got.AdmissionAllowed||got.ReleaseAllowed||got.CleanupAllowed{t.Fatal("host isolation or missing evidence failure",got,err)}
 // Duplicates must also be denied when the batch length is within bounds.
 b.Observations=append(b.Observations,b.Observations[0])
 if _,err:=InspectReconciliation(cp,"generation",now,&cp,b);!errors.Is(err,ErrReconciliationUnverified){t.Fatal("duplicate accepted",err)}
}


func TestReconciliationStalenessAndAnchor(t *testing.T){
 cp,now,b:=reconcileFixture(t,Cleaning)
 // Both checkpoint and observations are historically valid, but too old
 // for a new review round. Snapshot age must not refresh evidence.
 report,err:=InspectReconciliation(cp,"generation",now.Add(cp.Checkpoint.Baseline.MaxAge+time.Second),&cp,b)
 if err!=nil||report.Entries[0].Reason!=ReasonStale||report.ReleaseAllowed{t.Fatal("stale observations accepted",err)}
 prior:=cp
 prior.Revision--
 prior.Checkpoint.Entries=append([]CheckpointEntry(nil),cp.Checkpoint.Entries...)
 prior.Checkpoint.Entries[0].Lifecycle.State=Reserved
 prior.Checkpoint.Entries[0].Lifecycle.Revision=1
 report,err=InspectReconciliation(cp,"generation",now,&prior,b)
 if err!=nil||report.Relation!=RecoveryOneAhead||report.Entries[0].Reason!=ReasonAnchor||report.ReleaseAllowed{t.Fatal("one-ahead review accepted",err)}
 b.Observations=nil
 report,err=InspectReconciliation(cp,"generation",now,&cp,b)
 if err!=nil||report.Entries[0].Reason!=ReasonMissing||report.ReleaseAllowed{t.Fatal("missing evidence accepted",err)}
}
