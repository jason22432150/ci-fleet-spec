package capacity

import (
 "errors"
 "testing"
 "time"
)

func TestCheckpointSuccessor(t *testing.T){
 l,now,res:=lifecycleFixture(t)
 snapshot:=func()Checkpoint{
  t.Helper()
  c,err:=l.Checkpoint("g");if err!=nil{t.Fatal(err)}
  return c
 }
 prior:=snapshot()
 cleaningLife:=advanceFixture(t,l,res.Reservation,res.Lifecycle,Cleaning)
 cleaning:=snapshot()
 if _,err:=l.AdvanceLifecycle(LifecycleUpdate{res.Reservation,cleaningLife.Revision,Released,terminalFixture(*now)});err!=nil{t.Fatal(err)}
 released:=snapshot()
 if _,err:=l.Reserve(ReserveRequest{"second","pool-b","mac-b",1});err!=nil{t.Fatal(err)}
 added:=snapshot()
 if _,err:=l.Reserve(ReserveRequest{"third","pool-b","mac-b",1});err!=nil{t.Fatal(err)}
 multi:=snapshot()

 clone:=func(c Checkpoint)Checkpoint{
  t.Helper()
  raw,err:=EncodeCheckpoint(c);if err!=nil{t.Fatal(err)}
  out,err:=DecodeCheckpoint(raw);if err!=nil{t.Fatal(err)}
  return out
 }
 changedCount:=clone(prior);changedCount.Entries[0].Reservation.Request.Count--
 changedBaseline:=clone(prior);changedBaseline.Baseline.Hosts[0].Budget.Slots++
 deleted:=clone(prior);deleted.Entries=nil
 deletedTombstone:=clone(released);deletedTombstone.Entries=nil
 timeAdvance:=clone(prior);timeAdvance.LastNow=timeAdvance.LastNow.Add(time.Second)
 changedTimestamp:=clone(prior);changedTimestamp.LastNow=changedTimestamp.LastNow.Add(time.Second);changedTimestamp.Entries[0].Lifecycle.UpdatedAt=changedTimestamp.LastNow
 badNew:=clone(added);badNew.Entries[1].Lifecycle.State=Cleaning;badNew.Entries[1].Lifecycle.Revision=2
 differentGeneration:=clone(prior);differentGeneration.Generation="other"
 cases:=[]struct{name string;from,to Checkpoint;ok bool}{
  {"no accounting change",prior,prior,true},
  {"clock only",prior,timeAdvance,true},
  {"cleaning",prior,cleaning,true},
  {"release",cleaning,released,true},
  {"new reservation",released,added,true},
  {"delete active",prior,deleted,false},
  {"delete tombstone",released,deletedTombstone,false},
  {"change identity",prior,changedCount,false},
  {"change baseline",prior,changedBaseline,false},
  {"skip transition",prior,released,false},
  {"resurrect tombstone",released,cleaning,false},
  {"clock rollback",timeAdvance,prior,false},
  {"timestamp rewrite",prior,changedTimestamp,false},
  {"new not reserved",released,badNew,false},
  {"multiple adds",released,multi,false},
  {"transition and add",cleaning,added,false},
  {"generation switch",prior,differentGeneration,false},
 }
 for _,tc:=range cases{t.Run(tc.name,func(t *testing.T){
  // Both sides must be independently valid, or the test does not
  // demonstrate the additional predecessor/successor protection.
  if _,err:=EncodeCheckpoint(tc.from);err!=nil{t.Fatal("invalid predecessor fixture",err)}
  if _,err:=EncodeCheckpoint(tc.to);err!=nil{t.Fatal("invalid successor fixture",err)}
  err:=validateCheckpointSuccessor(tc.from,tc.to)
  if tc.ok&&err!=nil||!tc.ok&&!errors.Is(err,ErrCheckpointSuccessor){t.Fatal("unexpected successor decision",err)}
 })}
}
