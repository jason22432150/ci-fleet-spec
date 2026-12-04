package capacity

import (
 "bytes"
 "context"
 "math"
 "testing"
 "time"
)

func TestCheckpointAccounting(t *testing.T){
 l,now,res:=lifecycleFixture(t)
 life:=advanceFixture(t,l,res.Reservation,res.Lifecycle,Cleaning)
 if _,err:=l.AdvanceLifecycle(LifecycleUpdate{res.Reservation,life.Revision,Released,terminalFixture(*now)});err!=nil{t.Fatal(err)}
 active,err:=l.Reserve(ReserveRequest{"active","pool-b","mac-b",3});if err!=nil{t.Fatal(err)}
 advanceFixture(t,l,active.Reservation,active.Lifecycle,Quarantined)
 c,err:=l.Checkpoint("generation-a");if err!=nil{t.Fatal(err)}
 raw,err:=EncodeCheckpoint(c);if err!=nil{t.Fatal(err)}
 loaded,err:=DecodeCheckpoint(raw);if err!=nil{t.Fatal(err)}
 again,err:=EncodeCheckpoint(loaded);if err!=nil||!bytes.Equal(raw,again){t.Fatal("round trip")}
 remaining,err:=InspectCheckpoint(loaded)
 if err!=nil||len(loaded.Entries)!=2||remaining.Hosts[0].Budget.Slots!=1||
  remaining.Agents[0].Budget.Slots!=4||remaining.Agents[1].Budget.Slots!=1||
  remaining.Pools[0].Remaining!=4||remaining.Pools[1].Remaining!=1{t.Fatal("accounting mismatch",err)}
 if loaded.Entries[0].Lifecycle.State!=Quarantined||loaded.Entries[1].Lifecycle.State!=Released{t.Fatal("lost lifecycle")}
 c.Baseline.Pools[0].Profile.SDKs["xcode"]="changed"
 if l.baseline.Pools[0].Profile.SDKs["xcode"]!="16.4"{t.Fatal("baseline alias")}
}

func TestCheckpointRejects(t *testing.T){
 for _,name:=range []string{"version","generation","duplicate","host mismatch","repository mismatch","demand mismatch","zero count","excess count","future creation","future lifecycle","before creation","invalid revision","invalid state","oversubscribed","unverified baseline","stale original pool","unknown agent"}{t.Run(name,func(t *testing.T){
  l,_,_:=lifecycleFixture(t)
  c,err:=l.Checkpoint("g");if err!=nil{t.Fatal(err)}
  e:=&c.Entries[0]
  switch name{
  case "version":c.Version++
  case "generation":c.Generation=""
  case "duplicate":c.Entries=append(c.Entries,*e)
  case "host mismatch":e.Reservation.HostID="wrong"
  case "repository mismatch":e.Reservation.RepositoryID++
  case "demand mismatch":e.Reservation.PerRunner.CPU++
  case "zero count":e.Reservation.Request.Count=0
  case "excess count":e.Reservation.Request.Count=math.MaxInt64
  case "future creation":e.Reservation.CreatedAt=c.LastNow.Add(time.Second)
  case "future lifecycle":e.Lifecycle.UpdatedAt=c.LastNow.Add(time.Second)
  case "before creation":e.Lifecycle.UpdatedAt=e.Reservation.CreatedAt.Add(-time.Second)
  case "invalid revision":e.Lifecycle.Revision=7
  case "invalid state":e.Lifecycle.State=Released
  case "oversubscribed":other:=*e;other.Reservation.Request.ID="other";c.Entries=append(c.Entries,other)
  case "unverified baseline":c.Baseline.Pools[0].Verified=false
  case "stale original pool":c.Baseline.Pools[0].ObservedAt=c.LastNow.Add(-time.Hour)
  case "unknown agent":e.Reservation.Request.AgentID="missing"
  }
  if _,err:=EncodeCheckpoint(c);err==nil{t.Fatal("invalid checkpoint accepted")}
 })}
}

func TestCheckpointEncoding(t *testing.T){
 l,_,_:=lifecycleFixture(t)
 c,err:=l.Checkpoint("g");if err!=nil{t.Fatal(err)}
 raw,err:=EncodeCheckpoint(c);if err!=nil{t.Fatal(err)}
 for _,bad:=range [][]byte{nil,[]byte("{}"),append(append([]byte(nil),raw...),' '),
  bytes.Replace(raw,[]byte(`"Version":1`),[]byte(`"Version":1,"Version":1`),1),
  bytes.Replace(raw,[]byte(`"Version":1`),[]byte(`"Version":1,"Unknown":true`),1)}{
  if _,err:=DecodeCheckpoint(bad);err==nil{t.Fatal("ambiguous encoding accepted")}
 }
}

func TestSQLiteCheckpointInvalidInput(t *testing.T){
 ctx:=context.Background()
 if _,err:=OpenSQLiteCheckpointStore(ctx,nil);err==nil{t.Fatal("nil db")}
 var s *SQLiteCheckpointStore
 if _,err:=s.Save(ctx,0,Checkpoint{});err==nil{t.Fatal("nil store")}
 if _,err:=s.Load(ctx);err==nil{t.Fatal("nil store")}
}
