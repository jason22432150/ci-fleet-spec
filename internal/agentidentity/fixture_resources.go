package agentidentity

import (
 "crypto/tls"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/capacity"
 "github.com/jason22432150/ci-fleet-spec/internal/routing"
)

// Synthetic reports are assertions, not measured or independently verified
// host inventory. They can only lower a fixed fixture ceiling.
type fixtureResourceReport struct {
 host,agent capacity.Budget
 sequence uint64
}

type fixtureResourceReports struct {
 heartbeats *fixtureHeartbeats
 // Protected by heartbeats.mu, along with sequence and clock observations.
 reports map[string]fixtureResourceReport
}

func newFixtureResourceReports(h *fixtureHeartbeats)*fixtureResourceReports{
 return &fixtureResourceReports{heartbeats:h,reports:make(map[string]fixtureResourceReport)}
}

func fixtureResourceBound(b capacity.Budget)bool{
 return !b.Verified&&b.ObservedAt.IsZero()&&b.Slots>=0&&b.Slots<=4&&
 b.Resources.CPU>=0&&b.Resources.CPU<=8000&&
 b.Resources.Memory>=0&&b.Resources.Memory<=16384&&
 b.Resources.Disk>=0&&b.Resources.Disk<=65536
}

// A report attaches once to the current fresh heartbeat, never extends it.
// Identity is derived only from the authenticated server-side TLS connection.
func(f *fixtureResourceReports)receive(c *tls.Conn,seq uint64,host,agent capacity.Budget)error{
 if f==nil||f.heartbeats==nil||c==nil||seq==0||!fixtureResourceBound(host)||!fixtureResourceBound(agent){return errHeartbeat}
 h:=f.heartbeats
 h.mu.Lock();defer h.mu.Unlock()
 now,err:=h.observe();if err!=nil{return errHeartbeat}
 s:=c.ConnectionState();if !s.HandshakeComplete{return errHeartbeat}
 b,err:=resolveFixtureClient(h.registry,s,now);if err!=nil{return errHeartbeat}
 if b.HostID!="host-a"||(b.AgentID!="agent-a"&&b.AgentID!="agent-b"){return errHeartbeat}
 rec,ok:=h.records[b.AgentID]
 if !ok||rec.binding!=b||rec.sequence!=seq||now.Sub(rec.received)>=heartbeatStale{return errHeartbeat}
 if old,ok:=f.reports[b.AgentID];ok&&old.sequence>=seq{return errHeartbeat}
 if f.reports==nil{return errHeartbeat}
 f.reports[b.AgentID]=fixtureResourceReport{host:host,agent:agent,sequence:seq}
 return nil
}

func lowerBudget(a,b capacity.Budget)capacity.Budget{
 if b.Slots<a.Slots{a.Slots=b.Slots}
 if b.Resources.CPU<a.Resources.CPU{a.Resources.CPU=b.Resources.CPU}
 if b.Resources.Memory<a.Resources.Memory{a.Resources.Memory=b.Resources.Memory}
 if b.Resources.Disk<a.Resources.Disk{a.Resources.Disk=b.Resources.Disk}
 if b.ObservedAt.Before(a.ObservedAt){a.ObservedAt=b.ObservedAt}
 return a
}

// estimate is a closed synthetic fixture, not a live admission or reservation
// interface. Both expected siblings must report on their current heartbeat.
// No reported host budget is ever summed with another.
func(f *fixtureResourceReports)estimate()(capacity.Plan,error){
 if f==nil||f.heartbeats==nil{return capacity.Plan{},errHeartbeat}
 h:=f.heartbeats
 h.mu.Lock();defer h.mu.Unlock()
 now,err:=h.observe();if err!=nil{return capacity.Plan{},errHeartbeat}
 h.registry.mu.RLock();defer h.registry.mu.RUnlock()
 platform:=routing.Platform{OS:"macos",Arch:"arm64"}
 req:=capacity.Request{
  Profile:capacity.Profile{RepositoryID:7,Platform:platform,OSVersion:"15",PerRunner:capacity.Resources{CPU:2000,Memory:4096,Disk:16384}},
  RepositoryTrustVerified:true,PoolBudgetVerified:true,PoolRemaining:8,Now:now,MaxAge:heartbeatStale,
 }
 var shared capacity.Budget
 for j,id:=range []string{"agent-a","agent-b"}{
  b,ok:=h.registry.byAgent[id]
  rec,seen:=h.records[id]
  report,reported:=f.reports[id]
  if !ok||b.Revoked||b.HostID!="host-a"||!seen||rec.binding!=b||!reported||
   report.sequence!=rec.sequence||now.Sub(rec.received)>=heartbeatStale{return capacity.Plan{},errHeartbeat}
  host,agent:=report.host,report.agent
  // Verified is confined to this synthetic estimate, never exported as
  // actual trusted host evidence or used by a durable ledger.
  host.Verified=true;host.ObservedAt=rec.received
  agent.Verified=true;agent.ObservedAt=rec.received
  if j==0{shared=host}else{shared=lowerBudget(shared,host)}
  req.Agents=append(req.Agents,capacity.Agent{ID:id,HostID:b.HostID,Platform:platform,OSVersion:"15",Provider:"native",RepositoryID:7,Online:true,ProviderReady:true,PowerAllowed:true,Budget:agent})
 }
 req.Hosts=[]capacity.Host{{ID:"host-a",Budget:shared}}
 return capacity.Estimate(req)
}
