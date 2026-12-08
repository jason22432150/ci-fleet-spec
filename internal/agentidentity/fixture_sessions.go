package agentidentity

import (
 "context"
 "crypto/tls"
 "time"
)

// heartbeatSession is a controller-local fencing token. It is never sent
// over the wire and is valid only for this Registry/Controller process.
type heartbeatSession struct {
 binding Binding
 generation uint64
}

// beginSession fences any earlier connection for this Agent after a fresh,
// mutually authenticated TLS handshake. The token is process-local.
func(h *fixtureHeartbeats)beginSession(c *tls.Conn)(heartbeatSession,error){
 if h==nil||c==nil{return heartbeatSession{},errHeartbeat}
 h.mu.Lock();defer h.mu.Unlock()
 if h.sessions==nil{return heartbeatSession{},errHeartbeat}
 now,err:=h.observe();if err!=nil{return heartbeatSession{},errHeartbeat}
 state:=c.ConnectionState()
 if !state.HandshakeComplete{return heartbeatSession{},errHeartbeat}
 b,err:=resolveFixtureClient(h.registry,state,now);if err!=nil{return heartbeatSession{},errHeartbeat}
 var next uint64
 if h.store!=nil{
  ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel()
  next,err=h.store.BeginSession(ctx,b);if err!=nil{return heartbeatSession{},errHeartbeat}
 }else{
  previous:=h.sessions[b.AgentID]
  if previous==^uint64(0){return heartbeatSession{},errHeartbeat}
  next=previous+1
 }
 h.sessions[b.AgentID]=next
 return heartbeatSession{binding:b,generation:next},nil
}

// receiveSession accepts only the most recently established authenticated
// connection. Registry read-lock spans the final check and state mutation,
// so a concurrent revocation cannot interleave with acceptance.
func(h *fixtureHeartbeats)receiveSession(c *tls.Conn,session heartbeatSession,seq uint64)error{
 if h==nil||c==nil||seq==0||session.generation==0||!validID(session.binding.AgentID){return errHeartbeat}
 h.mu.Lock();defer h.mu.Unlock()
 now,err:=h.observe();if err!=nil{return errHeartbeat}
 state:=c.ConnectionState()
 if !state.HandshakeComplete{return errHeartbeat}
 b,err:=resolveFixtureClient(h.registry,state,now)
 if err!=nil||b!=session.binding||h.sessions[b.AgentID]!=session.generation{return errHeartbeat}
 h.registry.mu.RLock();defer h.registry.mu.RUnlock()
 current,ok:=h.registry.byAgent[b.AgentID]
 if !ok||current!=b||current.Revoked{return errHeartbeat}
 previous,exists:=h.records[b.AgentID]
 if exists{
  if previous.binding!=b||seq<=previous.sequence{return errHeartbeat}
 }else if len(h.records)>=4096{return errHeartbeat}
 if h.store!=nil{
  ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel()
  if err=h.store.AcceptHeartbeat(ctx,b,session.generation,seq);err!=nil{return errHeartbeat}
 }
 h.records[b.AgentID]=heartbeatRecord{binding:b,sequence:seq,received:now}
 return nil
}
