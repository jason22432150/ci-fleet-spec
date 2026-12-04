package capacity

import (
 "errors"
 "math"
 "time"
)

type ReservationState string

const (
 Reserved ReservationState = "reserved"
 Provisioning ReservationState = "provisioning"
 Ready ReservationState = "ready"
 Busy ReservationState = "busy"
 Cleaning ReservationState = "cleaning"
 Quarantined ReservationState = "quarantined"
 Released ReservationState = "released"
)

// Lifecycle is a controller accounting state, never a claim that a real
// process started, stopped, succeeded or was contained.
type Lifecycle struct {
 State ReservationState
 Revision uint64
 UpdatedAt time.Time
}

// TerminalEvidence is an input from a future trusted reconciler, not
// proof produced by this package. All fields apply to the entire batch
// reservation. A timeout, offline heartbeat or direct process exit is
// insufficient. No release if an outstanding start can still happen.
type TerminalEvidence struct {
 ObservedAt time.Time
 OwnershipVerified bool
 LocalAbsentVerified bool
 RemoteAbsentVerified bool
 NoPendingStartVerified bool
 OperatorReviewed bool
}

type LifecycleUpdate struct {
 Reservation Reservation
 ExpectedRevision uint64
 Next ReservationState
 Terminal TerminalEvidence
}

var (
 ErrLifecycleTransition = errors.New("reservation lifecycle transition denied")
 ErrTerminalEvidence = errors.New("reservation terminal evidence unverified")
)

// ReadLifecycle returns historical accounting state, even if inventory
// is stale. No automatic expiry, deletion, or permission to start.
func(l *Ledger)ReadLifecycle(id string)(Lifecycle,bool){
 if l==nil||!validText(id){return Lifecycle{},false}
 l.mu.Lock();defer l.mu.Unlock()
 life,ok:=l.lifecycles[id]
 return life,ok
}

func allowedLifecycleTransition(from,to ReservationState)bool{
 if to==Quarantined{
  switch from{case Reserved,Provisioning,Ready,Busy,Cleaning:return true}
 }
 switch from{
 case Reserved:return to==Provisioning||to==Cleaning
 case Provisioning:return to==Ready||to==Cleaning
 case Ready:return to==Busy||to==Cleaning
 case Busy:return to==Cleaning
 case Cleaning,Quarantined:return to==Released
 }
 return false
}

func terminalEvidenceValid(e TerminalEvidence,life Lifecycle,now time.Time,age time.Duration)bool{
 return e.OwnershipVerified&&e.LocalAbsentVerified&&e.RemoteAbsentVerified&&e.NoPendingStartVerified&&
  (life.State!=Quarantined||e.OperatorReviewed)&&
  !e.ObservedAt.IsZero()&&!e.ObservedAt.Before(life.UpdatedAt)&&!e.ObservedAt.After(now)&&now.Sub(e.ObservedAt)<=age
}

// Checked addition of exactly the previously deducted resources. No
// caller-supplied amount, partial release, or overflow. Snapshot timestamps
// remain unchanged, so releasing never makes stale inventory fresh.
func creditReservation(b Budget,need Resources,count int64)(Budget,bool){
 if count<=0||!need.positive()||!b.Resources.nonnegative()||b.Slots<0||b.Slots>math.MaxInt64-count{return Budget{},false}
 add:=func(current,per int64)(int64,bool){
  if count>math.MaxInt64/per{return 0,false}
  n:=per*count
  if current>math.MaxInt64-n{return 0,false}
  return current+n,true
 }
 cpu,okCPU:=add(b.Resources.CPU,need.CPU)
 mem,okMem:=add(b.Resources.Memory,need.Memory)
 disk,okDisk:=add(b.Resources.Disk,need.Disk)
 if !okCPU||!okMem||!okDisk{return Budget{},false}
 b.Resources=Resources{CPU:cpu,Memory:mem,Disk:disk};b.Slots+=count
 return b,true
}

// AdvanceLifecycle applies a compare-and-swap transition under the same
// mutex as Reserve. Only an exact historical reservation and revision are
// accepted. Quarantine retains the debit; released IDs remain tombstones.
// No external effects, cleanup, cancellation, restart or automatic reuse.
// Callers must not treat an accounting transition as launch authority.
func(l *Ledger)AdvanceLifecycle(u LifecycleUpdate)(Lifecycle,error){
 if l==nil||!validText(u.Reservation.Request.ID)||u.ExpectedRevision==0{return Lifecycle{},ErrLedgerInvalid}
 l.mu.Lock();defer l.mu.Unlock()
 if l.now==nil||l.records==nil||l.lifecycles==nil{return Lifecycle{},ErrLedgerInvalid}
 id:=u.Reservation.Request.ID
 record,ok:=l.records[id]
 life,hasLife:=l.lifecycles[id]
 if !ok||!hasLife||record!=u.Reservation{return Lifecycle{},ErrReservationConflict}
 if life.Revision!=u.ExpectedRevision||life.Revision==math.MaxUint64||
  !allowedLifecycleTransition(life.State,u.Next){return Lifecycle{},ErrLifecycleTransition}
 now:=l.now()
 if now.IsZero()||now.Before(l.lastNow)||now.Before(life.UpdatedAt){return Lifecycle{},ErrLedgerInvalid}
 l.lastNow=now
 if u.Next!=Released{
  if u.Terminal!=(TerminalEvidence{}){return Lifecycle{},ErrLifecycleTransition}
 }else{
  if !terminalEvidenceValid(u.Terminal,life,now,l.maxAge){return Lifecycle{},ErrTerminalEvidence}
  h,hok:=l.hosts[record.HostID]
  a,aok:=l.agents[record.Request.AgentID]
  p,pok:=l.pools[record.Request.PoolID]
  n:=record.Request.Count
  if !hok||!aok||!pok||a.HostID!=record.HostID||a.RepositoryID!=record.RepositoryID||
   p.Profile.RepositoryID!=record.RepositoryID||p.Profile.PerRunner!=record.PerRunner||
   n<=0||p.Remaining<0||p.Remaining>math.MaxInt64-n{return Lifecycle{},ErrLedgerInvalid}
  hb,okH:=creditReservation(h.Budget,record.PerRunner,n)
  ab,okA:=creditReservation(a.Budget,record.PerRunner,n)
  if !okH||!okA{return Lifecycle{},ErrLedgerInvalid}
  // Nothing is written until all three credits have been validated.
  h.Budget=hb;a.Budget=ab;p.Remaining+=n
  l.hosts[h.ID]=h;l.agents[a.ID]=a;l.pools[p.ID]=p
 }
 next:=Lifecycle{State:u.Next,Revision:life.Revision+1,UpdatedAt:now}
 l.lifecycles[id]=next
 return next,nil
}
