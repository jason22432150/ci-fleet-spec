package capacity

import (
	"errors"
	"sync"
	"time"
)

// Pool is a verified residual slot budget for one exact Build Profile.
// The inventory snapshot must already exclude all previous commitments.
type Pool struct {
	ID string
	Profile Profile
	RepositoryTrustVerified bool
	Remaining int64
	Verified bool
	ObservedAt time.Time
}

type LedgerConfig struct {
	Hosts []Host
	Agents []Agent
	Pools []Pool
	MaxAge time.Duration
}

type ReserveRequest struct {
	ID, PoolID, AgentID string
	Count int64
}

// Reservation is an in-memory accounting record, not execution authority.
// It does not contain secrets or an externally usable lease/token.
type Reservation struct {
	Request ReserveRequest
	HostID string
	RepositoryID int64
	PerRunner Resources
	CreatedAt time.Time
}

type ReserveResult struct {
	Reservation Reservation
	Lifecycle Lifecycle
	Replay bool
}

var (
	ErrLedgerInvalid = errors.New("capacity ledger input unverified")
	ErrReservationConflict = errors.New("reservation identity conflict")
	ErrReservationUnavailable = errors.New("reservation capacity unavailable")
)

// Ledger serializes admission across all pools, hosts and agents in one
// process and one immutable inventory generation. Never copy a Ledger.
// Only explicit terminal-evidence accounting release is enabled; no
// refresh, expiry-based reclamation or recovery. Replacing a ledger
// while commitments exist is not safe. A future
// controller must persist/reconcile these records before any real start.
type Ledger struct {
	mu sync.Mutex
	hosts map[string]Host
	agents map[string]Agent
	pools map[string]Pool
	records map[string]Reservation
	lifecycles map[string]Lifecycle
	maxAge time.Duration
	now func()time.Time
	lastNow time.Time
	baseline LedgerConfig
}

func copySDKs(m map[string]string) map[string]string {
	if m==nil{return nil}
	out:=make(map[string]string,len(m))
	for k,v:=range m{out[k]=v}
	return out
}

func validSDKInventory(m map[string]string) bool {
	if len(m)>64{return false}
	for k,v:=range m{if !validText(k)||!validText(v){return false}}
	return true
}

func NewLedger(c LedgerConfig)(*Ledger,error){
	return newLedger(c,time.Now)
}

func newLedger(c LedgerConfig,clock func()time.Time)(*Ledger,error){
	if clock==nil||c.MaxAge<=0||c.MaxAge>5*time.Minute||
		len(c.Hosts)>4096||len(c.Agents)>4096||len(c.Pools)>4096{return nil,ErrLedgerInvalid}
	now:=clock()
	if now.IsZero(){return nil,ErrLedgerInvalid}
	l:=&Ledger{hosts:make(map[string]Host,len(c.Hosts)),agents:make(map[string]Agent,len(c.Agents)),
		pools:make(map[string]Pool,len(c.Pools)),records:make(map[string]Reservation),
		lifecycles:make(map[string]Lifecycle),maxAge:c.MaxAge,now:clock,lastNow:now}
	for _,h:=range c.Hosts{
		if !validText(h.ID){return nil,ErrLedgerInvalid}
		if _,ok:=l.hosts[h.ID];ok{return nil,ErrLedgerInvalid}
		l.hosts[h.ID]=h
	}
	for _,a:=range c.Agents{
		if !validText(a.ID)||!validText(a.HostID)||!validSDKInventory(a.SDKs){return nil,ErrLedgerInvalid}
		if _,ok:=l.agents[a.ID];ok{return nil,ErrLedgerInvalid}
		if _,ok:=l.hosts[a.HostID];!ok{return nil,ErrLedgerInvalid}
		a.SDKs=copySDKs(a.SDKs)
		l.agents[a.ID]=a
	}
	for _,p:=range c.Pools{
		if !validText(p.ID)||!validSDKInventory(p.Profile.SDKs){return nil,ErrLedgerInvalid}
		if _,ok:=l.pools[p.ID];ok{return nil,ErrLedgerInvalid}
		// Reuse the planner's profile and policy validation; freshness of
		// every actual budget is checked again inside Reserve.
		if _,err:=Estimate(Request{Profile:p.Profile,RepositoryTrustVerified:p.RepositoryTrustVerified,
			PoolBudgetVerified:p.Verified,PoolRemaining:p.Remaining,Now:now,MaxAge:c.MaxAge});err!=nil{
			return nil,ErrLedgerInvalid
		}
		p.Profile.SDKs=copySDKs(p.Profile.SDKs)
		l.pools[p.ID]=p
	}
	l.baseline=l.configLocked()
	return l,nil
}

// Reserve is all-or-nothing for a requested Agent and positive count.
// A repeated identical ID returns the historical record, even if stale,
// explicitly marked Replay; it never grants new capacity or permission
// to start again. A conflicting ID is denied. Failed requests do not
// create a record. Clock and inventory are controller-owned inputs.
func(l *Ledger)Reserve(r ReserveRequest)(ReserveResult,error){
	if l==nil||!validText(r.ID)||!validText(r.PoolID)||!validText(r.AgentID)||r.Count<=0{
		return ReserveResult{},ErrLedgerInvalid
	}
	l.mu.Lock();defer l.mu.Unlock()
	if l.now==nil||l.records==nil||l.lifecycles==nil{return ReserveResult{},ErrLedgerInvalid}
	if prior,ok:=l.records[r.ID];ok{
		if prior.Request!=r{return ReserveResult{},ErrReservationConflict}
		life,ok:=l.lifecycles[r.ID]
		if !ok{return ReserveResult{},ErrLedgerInvalid}
		return ReserveResult{Reservation:prior,Lifecycle:life,Replay:true},nil
	}
	if len(l.records)>=65536{return ReserveResult{},ErrReservationUnavailable}
	now:=l.now()
	if now.IsZero()||now.Before(l.lastNow){return ReserveResult{},ErrLedgerInvalid}
	l.lastNow=now
	p,pok:=l.pools[r.PoolID]
	a,aok:=l.agents[r.AgentID]
	h,hok:=l.hosts[a.HostID]
	if !pok||!aok||!hok{return ReserveResult{},ErrReservationUnavailable}
	if !p.Verified||p.ObservedAt.IsZero()||p.ObservedAt.After(now)||now.Sub(p.ObservedAt)>l.maxAge{
		return ReserveResult{},ErrReservationUnavailable
	}
	plan,err:=Estimate(Request{Profile:p.Profile,RepositoryTrustVerified:p.RepositoryTrustVerified,
		PoolBudgetVerified:p.Verified,PoolRemaining:p.Remaining,Now:now,MaxAge:l.maxAge,
		Hosts:[]Host{h},Agents:[]Agent{a}})
	if err!=nil||plan.Total<r.Count{return ReserveResult{},ErrReservationUnavailable}
	// The planner bounded Count by every residual resource ratio and slot
	// limit; no multiplication can overflow and no budget can go negative.
	h.Budget=deduct(h.Budget,p.Profile.PerRunner,r.Count)
	a.Budget=deduct(a.Budget,p.Profile.PerRunner,r.Count)
	p.Remaining-=r.Count
	record:=Reservation{Request:r,HostID:h.ID,RepositoryID:p.Profile.RepositoryID,
		PerRunner:p.Profile.PerRunner,CreatedAt:now}
	l.hosts[h.ID]=h;l.agents[a.ID]=a;l.pools[p.ID]=p;l.records[r.ID]=record
	life:=Lifecycle{State:Reserved,Revision:1,UpdatedAt:now}
	l.lifecycles[r.ID]=life
	return ReserveResult{Reservation:record,Lifecycle:life},nil
}
