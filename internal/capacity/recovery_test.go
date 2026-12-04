package capacity

import (
 "context"
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "testing"
 "time"
)

func TestRecoveryRelations(t *testing.T){
 ctx:=context.Background()
 d,s,now:=durableFixture(t)
 initial,err:=s.Load(ctx);if err!=nil{t.Fatal(err)}
 got,err:=d.Reserve(ctx,ReserveRequest{"first","pool-a","mac-a",1});if err!=nil{t.Fatal(err)}
 reserved,err:=s.Load(ctx);if err!=nil{t.Fatal(err)}
 if _,err:=d.AdvanceLifecycle(ctx,LifecycleUpdate{Reservation:got.Reservation,ExpectedRevision:1,Next:Cleaning});err!=nil{t.Fatal(err)}
 cleaning,err:=s.Load(ctx);if err!=nil{t.Fatal(err)}
 different,err:=s.Load(ctx);if err!=nil{t.Fatal(err)}
 different.Checkpoint.Entries[0].Reservation.Request.ID="other"
 cases:=[]struct{name string; current StoredCheckpoint; anchor *StoredCheckpoint; want RecoveryRelation}{
  {"empty unanchored",initial,nil,RecoveryUnanchored},
  {"unanchored",reserved,nil,RecoveryUnanchored},
  {"exact",reserved,&reserved,RecoveryExact},
  {"one ahead reserve",reserved,&initial,RecoveryOneAhead},
  {"one ahead lifecycle",cleaning,&reserved,RecoveryOneAhead},
  {"rollback",initial,&reserved,RecoveryRollback},
  {"same revision replacement",different,&cleaning,RecoveryDivergent},
  {"one ahead replacement",different,&reserved,RecoveryDivergent},
  {"revision gap",cleaning,&initial,RecoveryGap},
 }
 for _,tc:=range cases{t.Run(tc.name,func(t *testing.T){
  report,err:=InspectRecovery(tc.current,"generation",*now,tc.anchor)
  if err!=nil||report.Relation!=tc.want||report.AdmissionAllowed||report.Revision!=tc.current.Revision||
   len(report.Entries)!=len(tc.current.Checkpoint.Entries){t.Fatal("unexpected report",report,err)}
  raw,err:=EncodeCheckpoint(tc.current.Checkpoint);if err!=nil{t.Fatal(err)}
  sum:=sha256.Sum256(raw)
  if report.PayloadSHA256!=hex.EncodeToString(sum[:]){t.Fatal("digest mismatch")}
 })}
}

func TestRecoveryRejectsUnverified(t *testing.T){
 ctx:=context.Background();d,s,now:=durableFixture(t)
 if _,err:=d.Reserve(ctx,ReserveRequest{"first","pool-a","mac-a",1});err!=nil{t.Fatal(err)}
 for _,name:=range []string{"wrong generation","empty expected generation","zero clock","clock rollback","zero revision","revision too high","revision too low","invalid checkpoint","invalid anchor","wrong anchor generation","future anchor"}{t.Run(name,func(t *testing.T){
  cp,err:=s.Load(ctx);if err!=nil{t.Fatal(err)}
  previous,err:=s.Load(ctx);if err!=nil{t.Fatal(err)}
  var anchor *StoredCheckpoint
  expected:="generation";at:=*now
  switch name{
  case "wrong generation":expected="other"
  case "empty expected generation":expected=""
  case "zero clock":at=time.Time{}
  case "clock rollback":at=at.Add(-time.Second)
  case "zero revision":cp.Revision=0
  case "revision too high":cp.Revision++
  case "revision too low":cp.Revision--
  case "invalid checkpoint":cp.Checkpoint.Entries[0].Lifecycle.Revision=0
  case "invalid anchor":previous.Revision=0;anchor=&previous
  case "wrong anchor generation":previous.Checkpoint.Generation="other";anchor=&previous
  case "future anchor":previous.Checkpoint.LastNow=at.Add(time.Second);anchor=&previous
  }
  report,err:=InspectRecovery(cp,expected,at,anchor)
  if !errors.Is(err,ErrRecoveryUnverified)||report.AdmissionAllowed||report.Revision!=0||len(report.Entries)!=0{t.Fatal("invalid snapshot accepted",err)}
 })}
}

func TestRecoveryAllLifecycleStates(t *testing.T){
 ctx:=context.Background()
 for _,state:=range []ReservationState{Reserved,Provisioning,Ready,Busy,Cleaning,Quarantined,Released}{t.Run(string(state),func(t *testing.T){
  d,s,now:=durableFixture(t)
  got,err:=d.Reserve(ctx,ReserveRequest{"first","pool-a","mac-a",1});if err!=nil{t.Fatal(err)}
  life:=got.Lifecycle
  advance:=func(next ReservationState,e TerminalEvidence){
   t.Helper()
   life,err=d.AdvanceLifecycle(ctx,LifecycleUpdate{got.Reservation,life.Revision,next,e});if err!=nil{t.Fatal(err)}
  }
  switch state{
  case Provisioning:advance(Provisioning,TerminalEvidence{})
  case Ready:advance(Provisioning,TerminalEvidence{});advance(Ready,TerminalEvidence{})
  case Busy:advance(Provisioning,TerminalEvidence{});advance(Ready,TerminalEvidence{});advance(Busy,TerminalEvidence{})
  case Cleaning:advance(Cleaning,TerminalEvidence{})
  case Quarantined:advance(Quarantined,TerminalEvidence{})
  case Released:advance(Cleaning,TerminalEvidence{});advance(Released,terminalFixture(*now))
  }
  cp,err:=s.Load(ctx);if err!=nil{t.Fatal(err)}
  // A stale inventory is not refreshed by recovery. Inspection only.
  report,err:=InspectRecovery(cp,"generation",now.Add(time.Hour),&cp)
  if err!=nil||report.AdmissionAllowed||report.Relation!=RecoveryExact||len(report.Entries)!=1{t.Fatal("recovery",err)}
  want:=RecoveryHold
  if state==Quarantined{want=RecoveryQuarantine}
  if state==Released{want=RecoveryReverifyReleased}
  if report.Entries[0].Action!=want||report.Entries[0].Lifecycle.State!=state{t.Fatal("wrong action",report)}
  report.Entries[0].Reservation.Request.ID="changed"
  if cp.Checkpoint.Entries[0].Reservation.Request.ID!="first"{t.Fatal("aliased inspection")}
 })}
}
