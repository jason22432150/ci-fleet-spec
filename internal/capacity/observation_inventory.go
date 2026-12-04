package capacity

import (
 "errors"
 "time"
)

var ErrObservationInventory = errors.New("observation inventory unverified")

const maxObservationItems = 65536
const maxObservationPages = 65536

type InventorySource string
const (
 InventoryLocal InventorySource = "local"
 InventoryRemote InventorySource = "remote"
)

// A scope is either a whole physical host's managed runner inventory or
// a whole repository's managed remote inventory, never a reservation filter.
type InventoryScope struct {
 Source InventorySource
 HostID string
 RepositoryID int64
}

// InstanceID is a controller-issued correlation identity, not a PID or
// display name. ProcessIdentity is a host-scoped process incarnation
// assertion (boot identity + process start identity, not just PID).
// RemoteRunnerID may be zero locally before registration.
type InventoryRunner struct {
 InstanceID, ReservationID, HostID, AgentID, PoolID string
 RepositoryID int64
 LifecycleRevision uint64
 ProcessIdentity string
 RemoteRunnerID int64
 Busy bool
}

// Pages must form an exact numbered sequence. The terminal page and
// declared total are collector assertions, not proof of API pagination.
type InventoryPage struct {
 Index int
 Last bool
 ObservedAt time.Time
 Runners []InventoryRunner
}

type ScopedInventory struct {
 Scope InventoryScope
 RoundID, CollectorID string
 Verified, Complete bool
 Total int
 Pages []InventoryPage
}

type ObservationMetadata struct {
 // Local and Remote must be zero; counts are derived solely from pages.
 Observation ReconcileObservation
 // If FenceVerified, the asserted continuous fence covers the round.
 FenceSince time.Time
}

type ObservationRound struct {
 Generation, PayloadSHA256, RoundID string
 Revision int64
 StartedAt, FinishedAt time.Time
 Inventories []ScopedInventory
 Metadata []ObservationMetadata
}

type instanceBinding struct {
 ReservationID, HostID, AgentID, PoolID string
 RepositoryID int64
 LifecycleRevision uint64
}
func bindingOf(r InventoryRunner)instanceBinding{
 return instanceBinding{r.ReservationID,r.HostID,r.AgentID,r.PoolID,r.RepositoryID,r.LifecycleRevision}
}

type processKey struct{host,process string}
type remoteKey struct{repo,id int64}

func inObservationWindow(at time.Time,round ObservationRound)bool{
 return !at.IsZero()&&!at.Before(round.StartedAt)&&!at.After(round.FinishedAt)
}

// InspectObservationRound is an offline structural validator, not an
// authenticated collector. It requires every baseline host and every
// positive repository represented by a baseline pool or agent to be
// covered, including scopes with no reservations. Unknown managed
// instances block the entire round. No live calls, mutation or authority.
func InspectObservationRound(current StoredCheckpoint,expectedGeneration string,now time.Time,anchor *StoredCheckpoint,round ObservationRound)(ReconcileReport,error){
 recovery,err:=InspectRecovery(current,expectedGeneration,now,anchor)
 if err!=nil{return ReconcileReport{},err}
 invalid:=func()(ReconcileReport,error){return ReconcileReport{},ErrObservationInventory}
 age:=current.Checkpoint.Baseline.MaxAge
 if round.Generation!=recovery.Generation||round.Revision!=recovery.Revision||
  round.PayloadSHA256!=recovery.PayloadSHA256||!validText(round.RoundID)||
  !freshReconcileTime(round.StartedAt,recovery.LastNow,now,age)||
  !freshReconcileTime(round.FinishedAt,round.StartedAt,now,age)||
  len(round.Metadata)!=len(recovery.Entries){return invalid()}

 scopes:=map[InventoryScope]bool{}
 baseline:=current.Checkpoint.Baseline
 for _,h:=range baseline.Hosts{scopes[InventoryScope{Source:InventoryLocal,HostID:h.ID}]=true}
 for _,p:=range baseline.Pools{
  if p.Profile.RepositoryID<=0{return invalid()}
  scopes[InventoryScope{Source:InventoryRemote,RepositoryID:p.Profile.RepositoryID}]=true
 }
 for _,a:=range baseline.Agents{
  if a.RepositoryID<=0{return invalid()}
  scopes[InventoryScope{Source:InventoryRemote,RepositoryID:a.RepositoryID}]=true
 }
 if len(round.Inventories)!=len(scopes){return invalid()}
 expected:=make(map[string]RecoveryEntry,len(recovery.Entries))
 for _,e:=range recovery.Entries{expected[e.Reservation.Request.ID]=e}

 observations:=make(map[string]ReconcileObservation,len(round.Metadata))
 for _,m:=range round.Metadata{
  o:=m.Observation
  e,ok:=expected[o.ReservationID];if !ok{return invalid()}
  if _,dup:=observations[o.ReservationID];dup{return invalid()}
  r:=e.Reservation
  if o.HostID!=r.HostID||o.AgentID!=r.Request.AgentID||o.PoolID!=r.Request.PoolID||
   o.RepositoryID!=r.RepositoryID||o.Count!=r.Request.Count||o.LifecycleRevision!=e.Lifecycle.Revision||
   o.Local!=(RunnerObservation{})||o.Remote!=(RunnerObservation{})||o.Start.Pending<0{return invalid()}
  if !inObservationWindow(o.Host.ObservedAt,round)||!inObservationWindow(o.Agent.ObservedAt,round)||
   !inObservationWindow(o.Start.ObservedAt,round){return invalid()}
  if o.Start.FenceVerified{
   if m.FenceSince.IsZero()||m.FenceSince.After(round.StartedAt)||!o.Start.ObservedAt.Equal(round.FinishedAt){return invalid()}
  }else if !m.FenceSince.IsZero(){return invalid()}
  observations[o.ReservationID]=o
 }

 local:=map[string]InventoryRunner{}
 remote:=map[string]InventoryRunner{}
 processes:=map[processKey]bool{}
 localRemoteIDs:=map[remoteKey]bool{}
 remoteIDs:=map[remoteKey]bool{}
 completed:=map[InventoryScope]time.Time{}
 itemCount,pageCount:=0,0
 for _,inv:=range round.Inventories{
  if !scopes[inv.Scope]||inv.RoundID!=round.RoundID||!validText(inv.CollectorID)||!inv.Verified||!inv.Complete||
   inv.Total<0||inv.Total>maxObservationItems-itemCount||len(inv.Pages)==0||len(inv.Pages)>maxObservationPages-pageCount{return invalid()}
  if _,dup:=completed[inv.Scope];dup{return invalid()}
  pageCount+=len(inv.Pages)
  total:=0
  var last time.Time
  for i,page:=range inv.Pages{
   if page.Index!=i+1||page.Last!=(i==len(inv.Pages)-1)||!inObservationWindow(page.ObservedAt,round)||
    (!last.IsZero()&&page.ObservedAt.Before(last))||len(page.Runners)>inv.Total-total||
    (len(page.Runners)==0&&!(len(inv.Pages)==1&&inv.Total==0)){return invalid()}
   last=page.ObservedAt
   total+=len(page.Runners)
   for _,runner:=range page.Runners{
    e,ok:=expected[runner.ReservationID]
    if !ok||!validText(runner.InstanceID){return invalid()}
    r:=e.Reservation
    if runner.HostID!=r.HostID||runner.AgentID!=r.Request.AgentID||runner.PoolID!=r.Request.PoolID||
     runner.RepositoryID!=r.RepositoryID||runner.LifecycleRevision!=e.Lifecycle.Revision{return invalid()}
    rk:=remoteKey{runner.RepositoryID,runner.RemoteRunnerID}
    switch inv.Scope.Source{
    case InventoryLocal:
     pk:=processKey{runner.HostID,runner.ProcessIdentity}
     if inv.Scope.HostID!=runner.HostID||!validText(runner.ProcessIdentity)||runner.RemoteRunnerID<0||processes[pk]{return invalid()}
     if _,dup:=local[runner.InstanceID];dup{return invalid()}
     if runner.RemoteRunnerID>0{
      if localRemoteIDs[rk]{return invalid()}
      localRemoteIDs[rk]=true
     }
     processes[pk]=true
     local[runner.InstanceID]=runner
    case InventoryRemote:
     if inv.Scope.RepositoryID!=runner.RepositoryID||runner.ProcessIdentity!=""||runner.RemoteRunnerID<=0||remoteIDs[rk]{return invalid()}
     if _,dup:=remote[runner.InstanceID];dup{return invalid()}
     remoteIDs[rk]=true
     remote[runner.InstanceID]=runner
    default:return invalid()
    }
   }
  }
  if total!=inv.Total{return invalid()}
  itemCount+=total
  completed[inv.Scope]=last
 }

 // Correlate exact identity, not equal counts. Cross-reservation
 // collisions reject the entire round. Unmatched instances remain
 // positive evidence and are classified as conflicts, never absence.
 conflicts:=map[string]bool{}
 remoteOwner:=map[remoteKey]InventoryRunner{}
 for _,r:=range remote{remoteOwner[remoteKey{r.RepositoryID,r.RemoteRunnerID}]=r}
 for id,r:=range local{
  if r.RemoteRunnerID>0{
   if other,ok:=remoteOwner[remoteKey{r.RepositoryID,r.RemoteRunnerID}];ok&&other.InstanceID!=id{return invalid()}
  }
  other,ok:=remote[id]
  if ok&&bindingOf(r)!=bindingOf(other){return invalid()}
  if !ok||r.RemoteRunnerID!=other.RemoteRunnerID{conflicts[r.ReservationID]=true}
  o:=observations[r.ReservationID];o.Local.Present++;if r.Busy{o.Local.Busy++};observations[r.ReservationID]=o
 }
 for id,r:=range remote{
  if _,ok:=local[id];!ok{conflicts[r.ReservationID]=true}
  o:=observations[r.ReservationID];o.Remote.Present++;if r.Busy{o.Remote.Busy++};observations[r.ReservationID]=o
 }

 batch:=ReconcileBatch{Generation:round.Generation,PayloadSHA256:round.PayloadSHA256,Revision:round.Revision,
  Observations:make([]ReconcileObservation,0,len(observations))}
 for _,e:=range recovery.Entries{
  o:=observations[e.Reservation.Request.ID]
  // Use the earliest round time, not the last page, for conservative
  // freshness. Completeness and verification have already been required.
  o.Local.ObservedAt=round.StartedAt;o.Local.Verified=true;o.Local.Complete=true
  o.Remote.ObservedAt=round.StartedAt;o.Remote.Verified=true;o.Remote.Complete=true
  batch.Observations=append(batch.Observations,o)
 }
 report,err:=InspectReconciliation(current,expectedGeneration,now,anchor,batch)
 if err!=nil{return ReconcileReport{},err}
 for i:=range report.Entries{
  e:=&report.Entries[i]
  if conflicts[e.ReservationID]&&e.Disposition!=ReconcileBusy{
   e.Disposition=ReconcileConflict;e.Reason=ReasonMismatch
  }
 }
 return report,nil
}
