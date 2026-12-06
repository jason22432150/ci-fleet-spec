package agentidentity

import (
 "crypto/tls"
 "errors"
 "sync"
 "time"
)

var errHeartbeat=errors.New("fixture heartbeat unavailable")

const heartbeatStale=15*time.Second
const heartbeatOffline=45*time.Second

type heartbeatRecord struct{
 binding Binding
 sequence uint64
 received time.Time
}

// fixtureHeartbeats accepts only a verified server-side TLS connection.
// Sequence is per identity for this controller lifetime, not per reconnect.
// No capacity release, execution admission, or durable recovery is implied.
type fixtureHeartbeats struct{
 mu sync.Mutex
 registry *Registry
 clock func()time.Time
 lastNow time.Time
 records map[string]heartbeatRecord
 sessions map[string]uint64
 store *SQLiteIdentityStore
}

func newFixtureHeartbeats(r *Registry)*fixtureHeartbeats{
 return &fixtureHeartbeats{registry:r,clock:time.Now,records:make(map[string]heartbeatRecord),sessions:make(map[string]uint64)}
}

func newFixtureHeartbeatsWithStore(r *Registry,s *SQLiteIdentityStore)*fixtureHeartbeats{
 h:=newFixtureHeartbeats(r);h.store=s;return h
}

func(h *fixtureHeartbeats) observe()(time.Time,error){
 if h.clock==nil||h.registry==nil||h.records==nil{return time.Time{},errHeartbeat}
 now:=h.clock()
 if now.IsZero()||now.Before(h.lastNow){return time.Time{},errHeartbeat}
 h.lastNow=now
 return now,nil
}

func(h *fixtureHeartbeats) receive(c *tls.Conn,seq uint64)error{
 if h==nil||c==nil||seq==0{return errHeartbeat}
 h.mu.Lock();defer h.mu.Unlock()
 now,err:=h.observe();if err!=nil{return err}
 s:=c.ConnectionState()
 if !s.HandshakeComplete{return errHeartbeat}
 b,err:=resolveFixtureClient(h.registry,s,now);if err!=nil{return errHeartbeat}
 previous,exists:=h.records[b.AgentID]
 if exists{
  if previous.binding!=b||seq<=previous.sequence{return errHeartbeat}
 }else if len(h.records)>=4096{return errHeartbeat}
 h.records[b.AgentID]=heartbeatRecord{b,seq,now}
 return nil
}

// status is a historical diagnostic, never an admission decision.
// Recheck registry under its read lock, including revoked identities.
func(h *fixtureHeartbeats) status(id string)(string,error){
 if h==nil||!validID(id){return "",errHeartbeat}
 h.mu.Lock();defer h.mu.Unlock()
 now,err:=h.observe();if err!=nil{return "",err}
 h.registry.mu.RLock();defer h.registry.mu.RUnlock()
 b,ok:=h.registry.byAgent[id]
 if !ok{return "",errHeartbeat}
 if b.Revoked{return "revoked",nil}
 rec,ok:=h.records[id]
 if !ok{return "unknown",nil}
 if rec.binding!=b{return "",errHeartbeat}
 age:=now.Sub(rec.received)
 if age>=heartbeatOffline{return "offline",nil}
 if age>=heartbeatStale{return "stale",nil}
 return "online",nil
}
