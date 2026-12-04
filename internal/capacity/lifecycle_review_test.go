package capacity

import (
 "context"
 "errors"
 "sync"
 "testing"
 "time"
)

func reviewFixture(t *testing.T)(*DurableLedger,*fakeDurableStore,*time.Time,ObservationRound){
 t.Helper()
 ctx:=context.Background()
 d,s,now:=durableFixture(t)
 got,err:=d.Reserve(ctx,ReserveRequest{"first","pool-a","mac-a",2});if err!=nil{t.Fatal(err)}
 life,err:=d.AdvanceLifecycle(ctx,LifecycleUpdate{Reservation:got.Reservation,ExpectedRevision:1,Next:Cleaning});if err!=nil{t.Fatal(err)}
 cp,err:=d.CommittedCheckpoint(ctx);if err!=nil{t.Fatal(err)}
 recovery,err:=InspectRecovery(cp,"generation",*now,&cp);if err!=nil{t.Fatal(err)}
 r:=got.Reservation
 o:=ReconcileObservation{ReservationID:r.Request.ID,HostID:r.HostID,AgentID:r.Request.AgentID,PoolID:r.Request.PoolID,
 RepositoryID:r.RepositoryID,Count:r.Request.Count,LifecycleRevision:life.Revision,
 Host:NodeObservation{*now,true,true},Agent:NodeObservation{*now,true,true},
 Start:StartObservation{ObservedAt:*now,Verified:true,Complete:true,FenceVerified:true}}
 round:=ObservationRound{Generation:recovery.Generation,PayloadSHA256:recovery.PayloadSHA256,Revision:recovery.Revision,
 RoundID:"round-a",StartedAt:*now,FinishedAt:*now,Metadata:[]ObservationMetadata{{o,*now}}}
 for _,scope:=range []InventoryScope{{Source:InventoryLocal,HostID:r.HostID},{Source:InventoryRemote,RepositoryID:r.RepositoryID}}{
  round.Inventories=append(round.Inventories,ScopedInventory{Scope:scope,RoundID:round.RoundID,CollectorID:"collector",
   Verified:true,Complete:true,Pages:[]InventoryPage{{Index:1,Last:true,ObservedAt:*now}}})
 }
 return d,s,now,round
}

func TestLifecycleReviewOneShot(t *testing.T){
 ctx:=context.Background();d,s,now,round:=reviewFixture(t)
 before:=string(s.raw);revision,calls:=s.revision,s.calls
 ticket,err:=d.BeginLifecycleReview(ctx,round,"first")
 if err!=nil||ticket.LifecycleRevision!=2||ticket.Disposition!=ReconcileTerminalReview||ticket.Revision!=revision||ticket.RoundSHA256==""{t.Fatal("issue",ticket,err)}
 if _,err:=d.BeginLifecycleReview(ctx,round,"first");!errors.Is(err,ErrReviewDenied){t.Fatal("duplicate issue",err)}
 approval:=IndependentReview{ticket,"reviewer",*now,true}
 receipt,err:=d.CompleteLifecycleReview(ctx,round,approval)
 if err!=nil||receipt.Ticket!=ticket||receipt.ReviewerID!="reviewer"||receipt.ReleaseAllowed||receipt.AdmissionAllowed||receipt.CleanupAllowed{t.Fatal("receipt",receipt,err)}
 if _,err:=d.CompleteLifecycleReview(ctx,round,approval);!errors.Is(err,ErrReviewDenied){t.Fatal("replay",err)}
 if _,err:=d.BeginLifecycleReview(ctx,round,"first");!errors.Is(err,ErrReviewDenied){t.Fatal("reissue",err)}
 if string(s.raw)!=before||s.revision!=revision||s.calls!=calls||d.ledger.lifecycles["first"].State!=Cleaning||d.ledger.hosts["host-a"].Budget.Slots!=2{t.Fatal("review mutated accounting")}
}

func TestLifecycleReviewRejects(t *testing.T){
 for _,name:=range []string{"ticket digest","ticket reservation","ticket lifecycle","ticket expiry","round contents","round ID","reviewer collector","reviewer empty","not approved","review before issue","review future","expired","clock rollback","revision changed","store changed","cancelled"}{t.Run(name,func(t *testing.T){
  ctx:=context.Background();d,s,now,round:=reviewFixture(t)
  ticket,err:=d.BeginLifecycleReview(ctx,round,"first");if err!=nil{t.Fatal(err)}
  a:=IndependentReview{ticket,"reviewer",*now,true}
  switch name{
  case "ticket digest":a.Ticket.RoundSHA256="other"
  case "ticket reservation":a.Ticket.ReservationID="other"
  case "ticket lifecycle":a.Ticket.LifecycleRevision++
  case "ticket expiry":a.Ticket.ExpiresAt=a.Ticket.ExpiresAt.Add(time.Hour)
  case "round contents":round.Inventories[0].CollectorID="another"
  case "round ID":round.RoundID="other"
  case "reviewer collector":a.ReviewerID="collector"
  case "reviewer empty":a.ReviewerID=""
  case "not approved":a.Approved=false
  case "review before issue":a.ReviewedAt=now.Add(-time.Second)
  case "review future":a.ReviewedAt=now.Add(time.Second)
  case "expired":*now=ticket.ExpiresAt
  case "clock rollback":*now=now.Add(-time.Second)
  case "revision changed":
   if _,err:=d.Reserve(ctx,ReserveRequest{"second","pool-b","mac-b",1});err!=nil{t.Fatal(err)}
  case "store changed":
   cp,err:=s.Load(ctx);if err!=nil{t.Fatal(err)}
   cp.Checkpoint.Entries[0].Reservation.Request.ID="other"
   s.raw,err=EncodeCheckpoint(cp.Checkpoint);if err!=nil{t.Fatal(err)}
  case "cancelled":
   c,cancel:=context.WithCancel(ctx);cancel();ctx=c
  }
  revision,calls:=s.revision,s.calls
  got,err:=d.CompleteLifecycleReview(ctx,round,a)
  if err==nil||got!=(ReviewReceipt{})||s.revision!=revision||s.calls!=calls{t.Fatal("invalid review accepted or wrote",got,err)}
 })}
}

func TestLifecycleReviewIssueGate(t *testing.T){
 for _,name:=range []string{"busy","pending","unfenced","unknown target","expiry boundary","limit"}{t.Run(name,func(t *testing.T){
  ctx:=context.Background();d,s,now,round:=reviewFixture(t)
  target:="first"
  switch name{
  case "busy":
   o:=round.Metadata[0].Observation
   r:=inventoryRunner(o,"one",10,true);r.Busy=true
   inventorySet(&round.Inventories[0],*now,r)
  case "pending":round.Metadata[0].Observation.Start.Pending=1
  case "unfenced":round.Metadata[0].Observation.Start.FenceVerified=false;round.Metadata[0].FenceSince=time.Time{}
  case "unknown target":target="other"
  case "expiry boundary":*now=round.StartedAt.Add(d.ledger.maxAge)
  case "limit":
   d.reviewRevision=d.revision;d.reviewRounds=map[string]reviewSlot{}
   for i:=0;i<maxReviewRounds;i++{d.reviewRounds[string(rune(i+1))]=reviewSlot{}}
  }
  revision,calls:=s.revision,s.calls
  ticket,err:=d.BeginLifecycleReview(ctx,round,target)
  if err==nil||ticket!=(ReviewTicket{})||s.revision!=revision||s.calls!=calls{t.Fatal("unsafe ticket",ticket,err)}
 })}
}

func TestLifecycleReviewConcurrentCompletion(t *testing.T){
 ctx:=context.Background();d,s,now,round:=reviewFixture(t)
 ticket,err:=d.BeginLifecycleReview(ctx,round,"first");if err!=nil{t.Fatal(err)}
 a:=IndependentReview{ticket,"reviewer",*now,true}
 revision,calls:=s.revision,s.calls
 var wg sync.WaitGroup;out:=make(chan error,32)
 for i:=0;i<32;i++{wg.Add(1);go func(){defer wg.Done();_,err:=d.CompleteLifecycleReview(ctx,round,a);out<-err}()}
 wg.Wait();close(out)
 wins:=0
 for err:=range out{if err==nil{wins++}else if !errors.Is(err,ErrReviewDenied){t.Fatal(err)}}
 if wins!=1||s.revision!=revision||s.calls!=calls{t.Fatal("review replay or write")}
}
