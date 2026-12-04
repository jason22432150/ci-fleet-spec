// Package capacity computes an offline, single-pool allocation estimate.
// A plan never reserves resources, starts a provider, or authorizes a job.
package capacity

import (
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/jason22432150/ci-fleet-spec/internal/routing"
)

// Resources uses integer millicores and MiB. Remaining budgets must already
// exclude existing commitments, including busy and unknown runner slots.
// Host disk is conservatively treated as a shared budget in this first slice.
type Resources struct {
	CPU, Memory, Disk int64
}

type Budget struct {
	Resources Resources
	Slots int64
	Verified bool
	ObservedAt time.Time
}

type Profile struct {
	RepositoryID int64
	Platform routing.Platform
	OSVersion string
	SDKs map[string]string
	PerRunner Resources
}

type Host struct {
	ID string
	Budget Budget
}

type Agent struct {
	ID, HostID string
	Platform routing.Platform
	OSVersion string
	SDKs map[string]string
	Provider string
	RepositoryID int64
	Online, Draining, ProviderReady, PowerAllowed bool
	Priority int32
	Budget Budget
}

type Request struct {
	Profile Profile
	RepositoryTrustVerified bool
	PoolBudgetVerified bool
	PoolRemaining int64
	Now time.Time
	MaxAge time.Duration
	Hosts []Host
	Agents []Agent
}

// Available is the individual candidate ceiling before sibling competition.
// Planned is the amount allocated in this estimate, not a reservation.
type Candidate struct {
	AgentID, HostID string
	Available, Planned int64
	Reason string
}

type Plan struct {
	Total int64
	Candidates []Candidate
}

func validText(s string) bool {
	return len(s)>0 && len(s)<=128 && strings.TrimSpace(s)==s &&
		!strings.ContainsAny(s,"\x00\r\n\t")
}

func validPlatform(p routing.Platform) bool {
	return (p.OS=="macos" || p.OS=="linux" || p.OS=="windows") &&
		(p.Arch=="amd64" || p.Arch=="arm64")
}

func (r Resources) nonnegative() bool {
	return r.CPU>=0 && r.Memory>=0 && r.Disk>=0
}

func (r Resources) positive() bool {
	return r.CPU>0 && r.Memory>0 && r.Disk>0
}

func (b Budget) usable(now time.Time, age time.Duration) bool {
	return b.Verified && !b.ObservedAt.IsZero() && !b.ObservedAt.After(now) &&
		now.Sub(b.ObservedAt)<=age && b.Slots>=0 && b.Resources.nonnegative()
}

func min(a,b int64) int64 {
	if a<b{return a};return b
}

// Division before multiplication bounds all subsequent deductions, even
// with MaxInt64 resource values. Need is validated strictly positive.
func ceiling(b Budget, need Resources) int64 {
	return min(min(b.Slots,b.Resources.CPU/need.CPU),
		min(b.Resources.Memory/need.Memory,b.Resources.Disk/need.Disk))
}

func deduct(b Budget, need Resources,n int64) Budget {
	b.Slots-=n
	b.Resources.CPU-=need.CPU*n
	b.Resources.Memory-=need.Memory*n
	b.Resources.Disk-=need.Disk*n
	return b
}

func compatibleSDKs(want,have map[string]string) bool {
	for name,version:=range want {
		if have[name]!=version{return false}
	}
	return true
}

// Estimate validates unique inventory identities, filters by verified
// compatibility, freshness and readiness, then allocates a finite host and
// pool budget once. Deterministic rank: priority, individual capacity, ID.
// Inputs are read-only; there is no actual reservation or cross-pool lock.
func Estimate(r Request)(Plan,error){
	deny:=errors.New("capacity planning input unverified")
	p:=r.Profile
	if p.RepositoryID<=0 || !validPlatform(p.Platform) || !validText(p.OSVersion) ||
		!p.PerRunner.positive() || len(p.SDKs)>64 ||
		!r.RepositoryTrustVerified || !r.PoolBudgetVerified || r.PoolRemaining<0 ||
		r.Now.IsZero() || r.MaxAge<=0 || r.MaxAge>5*time.Minute ||
		len(r.Hosts)>4096 || len(r.Agents)>4096 {return Plan{},deny}
	for name,version:=range p.SDKs{
		if !validText(name)||!validText(version){return Plan{},deny}
	}
	hosts:=make(map[string]Budget,len(r.Hosts))
	for _,h:=range r.Hosts{
		if !validText(h.ID){return Plan{},deny}
		if _,exists:=hosts[h.ID];exists{return Plan{},deny}
		hosts[h.ID]=h.Budget
	}
	seen:=make(map[string]bool,len(r.Agents))
	type ranked struct{index int;priority int32}
	ranks:=make([]ranked,0,len(r.Agents))
	plan:=Plan{Candidates:make([]Candidate,0,len(r.Agents))}
	for _,a:=range r.Agents{
		if !validText(a.ID)||!validText(a.HostID)||seen[a.ID]{return Plan{},deny}
		seen[a.ID]=true
		c:=Candidate{AgentID:a.ID,HostID:a.HostID}
		host,exists:=hosts[a.HostID]
		switch{
		case !exists:c.Reason="host_unknown"
		case !host.usable(r.Now,r.MaxAge):c.Reason="host_budget_unverified"
		case !a.Online:c.Reason="agent_offline"
		case a.Draining:c.Reason="agent_draining"
		case a.Provider!="native"||!a.ProviderReady:c.Reason="provider_unready"
		case !a.PowerAllowed:c.Reason="power_policy_blocked"
		case a.RepositoryID!=p.RepositoryID:c.Reason="repository_scope_mismatch"
		case a.Platform!=p.Platform||a.OSVersion!=p.OSVersion:c.Reason="platform_mismatch"
		case !compatibleSDKs(p.SDKs,a.SDKs):c.Reason="sdk_mismatch"
		case !a.Budget.usable(r.Now,r.MaxAge):c.Reason="agent_budget_unverified"
		default:
			c.Available=min(ceiling(host,p.PerRunner),ceiling(a.Budget,p.PerRunner))
			if c.Available==0{c.Reason="capacity_exhausted"}else{
				c.Reason="candidate"
				ranks=append(ranks,ranked{len(plan.Candidates),a.Priority})
			}
		}
		plan.Candidates=append(plan.Candidates,c)
	}
	sort.Slice(ranks,func(i,j int)bool{
		a,b:=ranks[i],ranks[j]
		c,d:=plan.Candidates[a.index],plan.Candidates[b.index]
		if a.priority!=b.priority{return a.priority>b.priority}
		if c.Available!=d.Available{return c.Available>d.Available}
		return c.AgentID<d.AgentID
	})
	remaining:=r.PoolRemaining
	for _,rank:=range ranks{
		c:=&plan.Candidates[rank.index]
		host:=hosts[c.HostID]
		n:=min(remaining,min(c.Available,ceiling(host,p.PerRunner)))
		c.Planned=n
		if n==0{c.Reason="shared_host_or_pool_exhausted"}else{c.Reason="planned"}
		hosts[c.HostID]=deduct(host,p.PerRunner,n)
		remaining-=n
		plan.Total+=n
	}
	sort.Slice(plan.Candidates,func(i,j int)bool{return plan.Candidates[i].AgentID<plan.Candidates[j].AgentID})
	return plan,nil
}
