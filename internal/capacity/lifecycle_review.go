package capacity

import (
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "time"
)

var ErrReviewDenied=errors.New("lifecycle review denied or expired")
const maxReviewRounds=4096
const maxReviewBytes=32<<20

// ReviewTicket binds a review to one exact acknowledged durable state,
// observation round and reservation lifecycle. It is not a credential,
// signature, TerminalEvidence or permission to release resources.
type ReviewTicket struct{
 Generation, CheckpointSHA256, RoundID, RoundSHA256 string
 Revision int64
 ReservationID string
 LifecycleRevision uint64
 Disposition ReconcileDisposition
 IssuedAt, ExpiresAt time.Time
}

type IndependentReview struct{
 Ticket ReviewTicket
 ReviewerID string
 ReviewedAt time.Time
 Approved bool
}

type ReviewReceipt struct{
 Ticket ReviewTicket
 ReviewerID string
 ReviewedAt time.Time
 // Always false. Review completion is not execution authority.
 AdmissionAllowed, ReleaseAllowed, CleanupAllowed bool
}

type reviewSlot struct{
 ticket ReviewTicket
 consumed bool
}

func reviewRoundDigest(round ObservationRound)(string,error){
 // Called only after structural validation of all bounded inventories.
 raw,err:=json.Marshal(round)
 if err!=nil||len(raw)>maxReviewBytes{return "",ErrReviewDenied}
 sum:=sha256.Sum256(raw)
 return hex.EncodeToString(sum[:]),nil
}

func sameReviewTicket(a,b ReviewTicket)bool{
 if !a.IssuedAt.Equal(b.IssuedAt)||!a.ExpiresAt.Equal(b.ExpiresAt){return false}
 a.IssuedAt=b.IssuedAt;a.ExpiresAt=b.ExpiresAt
 return a==b
}

func reviewTarget(cp StoredCheckpoint,report ReconcileReport,id string)(Lifecycle,ReconcileDisposition,error){
 for _,e:=range report.Entries{
  if e.ReservationID!=id{continue}
  if e.Disposition!=ReconcileTerminalReview&&e.Disposition!=ReconcileTombstoneReview{return Lifecycle{},"",ErrReviewDenied}
  for _,entry:=range cp.Checkpoint.Entries{
   if entry.Reservation.Request.ID==id{return entry.Lifecycle,e.Disposition,nil}
  }
 }
 return Lifecycle{},"",ErrReviewDenied
}

// BeginLifecycleReview verifies the actual store against the ledger's
// acknowledged bytes under the same mutex as accounting writes. Only
// one ticket per round ID per durable revision is permitted, including
// consumed/expired tickets. Bounded in-memory state is not restart-safe.
// Callers must provide a stable, trusted observation round identity.
func(d *DurableLedger)BeginLifecycleReview(ctx context.Context,round ObservationRound,reservationID string)(ReviewTicket,error){
 if d==nil||!validText(reservationID){return ReviewTicket{},ErrReviewDenied}
 d.mu.Lock();defer d.mu.Unlock()
 if err:=d.usable(ctx);err!=nil{return ReviewTicket{},err}
 cp,err:=d.verify(ctx);if err!=nil{return ReviewTicket{},err}
 now:=d.observe();if now.IsZero(){return ReviewTicket{},ErrReviewDenied}
 report,err:=InspectObservationRound(cp,d.generation,now,&cp,round)
 if err!=nil{return ReviewTicket{},err}
 life,disposition,err:=reviewTarget(cp,report,reservationID);if err!=nil{return ReviewTicket{},err}
 digest,err:=reviewRoundDigest(round);if err!=nil{return ReviewTicket{},err}
 now=d.observe()
 expiry:=round.StartedAt.Add(cp.Checkpoint.Baseline.MaxAge)
 if now.IsZero()||!now.Before(expiry)||ctx.Err()!=nil{return ReviewTicket{},ErrReviewDenied}
 if d.reviewRevision!=d.revision{
  d.reviewRevision=d.revision
  d.reviewRounds=make(map[string]reviewSlot)
 }
 if _,exists:=d.reviewRounds[round.RoundID];exists||len(d.reviewRounds)>=maxReviewRounds{return ReviewTicket{},ErrReviewDenied}
 ticket:=ReviewTicket{Generation:d.generation,CheckpointSHA256:report.PayloadSHA256,
  RoundID:round.RoundID,RoundSHA256:digest,Revision:d.revision,ReservationID:reservationID,
  LifecycleRevision:life.Revision,Disposition:disposition,IssuedAt:now,ExpiresAt:expiry}
 d.reviewRounds[round.RoundID]=reviewSlot{ticket:ticket}
 return ticket,nil
}

// CompleteLifecycleReview checks a reviewer assertion against the issued
// ticket, revalidates the exact store and complete round, and consumes
// the ticket once. No write, lifecycle mutation or resource credit.
// Reviewer identity and approval are assertions, not authenticated here.
func(d *DurableLedger)CompleteLifecycleReview(ctx context.Context,round ObservationRound,review IndependentReview)(ReviewReceipt,error){
 if d==nil||!validText(review.ReviewerID)||!review.Approved{return ReviewReceipt{},ErrReviewDenied}
 d.mu.Lock();defer d.mu.Unlock()
 if err:=d.usable(ctx);err!=nil{return ReviewReceipt{},err}
 t:=review.Ticket
 slot,ok:=d.reviewRounds[t.RoundID]
 if !ok||slot.consumed||d.reviewRevision!=d.revision||t.Revision!=d.revision||
  !sameReviewTicket(slot.ticket,t)||round.RoundID!=t.RoundID{return ReviewReceipt{},ErrReviewDenied}
 cp,err:=d.verify(ctx);if err!=nil{return ReviewReceipt{},err}
 now:=d.observe()
 if now.IsZero()||now.Before(t.IssuedAt)||!now.Before(t.ExpiresAt)||
  review.ReviewedAt.IsZero()||review.ReviewedAt.Before(t.IssuedAt)||review.ReviewedAt.After(now){return ReviewReceipt{},ErrReviewDenied}
 report,err:=InspectObservationRound(cp,d.generation,now,&cp,round)
 if err!=nil{return ReviewReceipt{},err}
 life,disposition,err:=reviewTarget(cp,report,t.ReservationID);if err!=nil{return ReviewReceipt{},err}
 digest,err:=reviewRoundDigest(round);if err!=nil{return ReviewReceipt{},err}
 if report.PayloadSHA256!=t.CheckpointSHA256||digest!=t.RoundSHA256||
  life.Revision!=t.LifecycleRevision||disposition!=t.Disposition{return ReviewReceipt{},ErrReviewDenied}
 // Distinct asserted reviewer and collector IDs are necessary but do
 // not prove actual independence or authentication.
 for _,inv:=range round.Inventories{if inv.CollectorID==review.ReviewerID{return ReviewReceipt{},ErrReviewDenied}}
 now=d.observe()
 if now.IsZero()||!now.Before(t.ExpiresAt)||ctx.Err()!=nil{return ReviewReceipt{},ErrReviewDenied}
 slot.consumed=true
 d.reviewRounds[t.RoundID]=slot
 return ReviewReceipt{Ticket:slot.ticket,ReviewerID:review.ReviewerID,ReviewedAt:review.ReviewedAt},nil
}
