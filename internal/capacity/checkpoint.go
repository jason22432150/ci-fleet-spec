package capacity

import (
 "encoding/json"
 "errors"
 "sort"
 "time"
)

const checkpointVersion=1
const maxCheckpointBytes=32<<20

var ErrCheckpointInvalid=errors.New("capacity checkpoint unverified")

// Checkpoint is a nonsecret snapshot of one fixed inventory generation.
// Remaining budgets are recomputed from the original baseline, not
// trusted from a serialized residual counter. Not a restart authorization.
type Checkpoint struct {
 Version int
 Generation string
 Baseline LedgerConfig
 LastNow time.Time
 Entries []CheckpointEntry
}
type CheckpointEntry struct {
 Reservation Reservation
 Lifecycle Lifecycle
}

func(l *Ledger)configLocked()LedgerConfig{
 c:=LedgerConfig{MaxAge:l.maxAge}
 for _,h:=range l.hosts{c.Hosts=append(c.Hosts,h)}
 for _,a:=range l.agents{a.SDKs=copySDKs(a.SDKs);c.Agents=append(c.Agents,a)}
 for _,p:=range l.pools{p.Profile.SDKs=copySDKs(p.Profile.SDKs);c.Pools=append(c.Pools,p)}
 sort.Slice(c.Hosts,func(i,j int)bool{return c.Hosts[i].ID<c.Hosts[j].ID})
 sort.Slice(c.Agents,func(i,j int)bool{return c.Agents[i].ID<c.Agents[j].ID})
 sort.Slice(c.Pools,func(i,j int)bool{return c.Pools[i].ID<c.Pools[j].ID})
 return c
}

func cloneConfig(c LedgerConfig)LedgerConfig{
 out:=LedgerConfig{MaxAge:c.MaxAge,Hosts:append([]Host(nil),c.Hosts...),Agents:append([]Agent(nil),c.Agents...),Pools:append([]Pool(nil),c.Pools...)}
 for i:=range out.Agents{out.Agents[i].SDKs=copySDKs(out.Agents[i].SDKs)}
 for i:=range out.Pools{out.Pools[i].Profile.SDKs=copySDKs(out.Pools[i].Profile.SDKs)}
 return out
}

func(l *Ledger)Checkpoint(generation string)(Checkpoint,error){
 if l==nil||!validText(generation){return Checkpoint{},ErrCheckpointInvalid}
 l.mu.Lock();defer l.mu.Unlock()
 if l.now==nil||l.lastNow.IsZero()||l.records==nil||len(l.records)!=len(l.lifecycles){return Checkpoint{},ErrCheckpointInvalid}
 c:=Checkpoint{Version:checkpointVersion,Generation:generation,Baseline:cloneConfig(l.baseline),LastNow:l.lastNow,Entries:make([]CheckpointEntry,0,len(l.records))}
 for id,r:=range l.records{
  life,ok:=l.lifecycles[id];if !ok{return Checkpoint{},ErrCheckpointInvalid}
  c.Entries=append(c.Entries,CheckpointEntry{r,life})
 }
 sort.Slice(c.Entries,func(i,j int)bool{return c.Entries[i].Reservation.Request.ID<c.Entries[j].Reservation.Request.ID})
 if _,err:=validateCheckpoint(c);err!=nil{return Checkpoint{},err}
 return c,nil
}

func reachableLifecycle(l Lifecycle)bool{
 // Finite acyclic state graph: accept only state/revision pairs that
 // can be reached in precisely revision-1 transitions.
 if l.Revision<1||l.Revision>7{return false}
 states:=[]ReservationState{Reserved,Provisioning,Ready,Busy,Cleaning,Quarantined,Released}
 current:=map[ReservationState]bool{Reserved:true}
 for i:=uint64(1);i<l.Revision;i++{
  next:=map[ReservationState]bool{}
  for from:=range current{for _,to:=range states{if allowedLifecycleTransition(from,to){next[to]=true}}}
  current=next
 }
 return current[l.State]
}

// Validate all identities, time bounds and accounting before accepting
// persistence bytes. This reconstructs a read-only inspection result,
// NOT a usable Ledger. Historical terminal evidence is not authenticated
// by this format; no restore/start API is exposed.
func validateCheckpoint(c Checkpoint)(LedgerConfig,error){
 if c.Version!=checkpointVersion||!validText(c.Generation)||c.LastNow.IsZero()||len(c.Entries)>65536{return LedgerConfig{},ErrCheckpointInvalid}
 base,err:=newLedger(c.Baseline,func()time.Time{return c.LastNow})
 if err!=nil{return LedgerConfig{},ErrCheckpointInvalid}
 originalHosts:=make(map[string]Host,len(base.hosts));for id,h:=range base.hosts{originalHosts[id]=h}
 originalAgents:=make(map[string]Agent,len(base.agents));for id,a:=range base.agents{originalAgents[id]=a}
 originalPools:=make(map[string]Pool,len(base.pools));for id,p:=range base.pools{originalPools[id]=p}
 seen:=map[string]bool{}
 for _,e:=range c.Entries{
  r,life:=e.Reservation,e.Lifecycle
  q:=r.Request
  if !validText(q.ID)||!validText(q.PoolID)||!validText(q.AgentID)||q.Count<=0||seen[q.ID]||
   r.CreatedAt.IsZero()||r.CreatedAt.After(c.LastNow)||life.UpdatedAt.Before(r.CreatedAt)||life.UpdatedAt.After(c.LastNow)||
   !reachableLifecycle(life){return LedgerConfig{},ErrCheckpointInvalid}
  seen[q.ID]=true
  a,aok:=base.agents[q.AgentID];h,hok:=base.hosts[r.HostID];p,pok:=base.pools[q.PoolID]
  if !aok||!hok||!pok||a.HostID!=h.ID||a.RepositoryID!=r.RepositoryID||
   p.Profile.RepositoryID!=r.RepositoryID||p.Profile.PerRunner!=r.PerRunner{return LedgerConfig{},ErrCheckpointInvalid}
  // Verify every historical reservation against its original baseline,
  // using the original creation time, before accounting active debits.
  originalH,originalA,originalP:=originalHosts[h.ID],originalAgents[a.ID],originalPools[p.ID]
  if originalP.ObservedAt.IsZero()||originalP.ObservedAt.After(r.CreatedAt)||r.CreatedAt.Sub(originalP.ObservedAt)>c.Baseline.MaxAge{return LedgerConfig{},ErrCheckpointInvalid}
  plan,err:=Estimate(Request{Profile:p.Profile,RepositoryTrustVerified:p.RepositoryTrustVerified,PoolBudgetVerified:p.Verified,
   PoolRemaining:originalP.Remaining,Now:r.CreatedAt,MaxAge:c.Baseline.MaxAge,Hosts:[]Host{originalH},Agents:[]Agent{originalA}})
  if err!=nil||plan.Total<q.Count{return LedgerConfig{},ErrCheckpointInvalid}
  if life.State==Released{continue}
  if q.Count>p.Remaining||q.Count>ceiling(h.Budget,r.PerRunner)||q.Count>ceiling(a.Budget,r.PerRunner){return LedgerConfig{},ErrCheckpointInvalid}
  h.Budget=deduct(h.Budget,r.PerRunner,q.Count);a.Budget=deduct(a.Budget,r.PerRunner,q.Count);p.Remaining-=q.Count
  base.hosts[h.ID]=h;base.agents[a.ID]=a;base.pools[p.ID]=p
 }
 return base.configLocked(),nil
}

// InspectCheckpoint returns recomputed residual accounting for review only.
func InspectCheckpoint(c Checkpoint)(LedgerConfig,error){return validateCheckpoint(c)}

// EncodeCheckpoint uses JSON timestamps (no monotonic clock
// component) and bounded JSON. No credentials or live launch state.
func EncodeCheckpoint(c Checkpoint)([]byte,error){
 if _,err:=validateCheckpoint(c);err!=nil{return nil,err}
 raw,err:=json.Marshal(c)
 if err!=nil||len(raw)>maxCheckpointBytes{return nil,ErrCheckpointInvalid}
 return raw,nil
}

func DecodeCheckpoint(raw []byte)(Checkpoint,error){
 if len(raw)==0||len(raw)>maxCheckpointBytes{return Checkpoint{},ErrCheckpointInvalid}
 var c Checkpoint
 if err:=json.Unmarshal(raw,&c);err!=nil{return Checkpoint{},ErrCheckpointInvalid}
 // Exact canonical encoding denies unknown/duplicate fields, trailing
 // bytes, ambiguous numbers and alternative representations.
 canonical,err:=EncodeCheckpoint(c)
 if err!=nil||string(canonical)!=string(raw){return Checkpoint{},ErrCheckpointInvalid}
 return c,nil
}
