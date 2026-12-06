package agentidentity

import (
 "context"
 "crypto/rand"
 "crypto/tls"
 "encoding/binary"
 "io"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/capacity"
)

// Distinct fixture-only protocol: one challenge, combined heartbeat and
// resource report, one echoed acknowledgement. No claimed identity,
// timestamp or verification flag on the wire.
const resourceFrameSize=89

func encodeFixtureBudget(dst []byte,b capacity.Budget){
 for i,v:=range []int64{b.Slots,b.Resources.CPU,b.Resources.Memory,b.Resources.Disk}{
  binary.BigEndian.PutUint64(dst[i*8:],uint64(v))
 }
}

func decodeFixtureBudget(src []byte)capacity.Budget{
 return capacity.Budget{Slots:int64(binary.BigEndian.Uint64(src)),
  Resources:capacity.Resources{CPU:int64(binary.BigEndian.Uint64(src[8:])),Memory:int64(binary.BigEndian.Uint64(src[16:])),Disk:int64(binary.BigEndian.Uint64(src[24:]))}}
}

// Commit both records under the same mutex; take the registry read lock
// for the final binding check and mutation. Revocation cannot interleave
// with that final check. This is not a durable transaction or admission.
func(f *fixtureResourceReports)receiveCombined(c *tls.Conn,session heartbeatSession,seq uint64,host,agent capacity.Budget)error{
 if f==nil||f.heartbeats==nil||c==nil||seq==0||session.generation==0||!fixtureResourceBound(host)||!fixtureResourceBound(agent){return errHeartbeat}
 h:=f.heartbeats
 h.mu.Lock();defer h.mu.Unlock()
 now,err:=h.observe();if err!=nil{return errHeartbeat}
 s:=c.ConnectionState();if !s.HandshakeComplete{return errHeartbeat}
 b,err:=resolveFixtureClient(h.registry,s,now);if err!=nil{return errHeartbeat}
 if b.HostID!="host-a"||(b.AgentID!="agent-a"&&b.AgentID!="agent-b"){return errHeartbeat}
 h.registry.mu.RLock();defer h.registry.mu.RUnlock()
 current,ok:=h.registry.byAgent[b.AgentID]
 if !ok||current!=b||current.Revoked||f.reports==nil||session.binding!=b||h.sessions[b.AgentID]!=session.generation{return errHeartbeat}
 if previous,exists:=h.records[b.AgentID];exists{
  if previous.binding!=b||seq<=previous.sequence{return errHeartbeat}
 }else if len(h.records)>=4096{return errHeartbeat}
 if old,ok:=f.reports[b.AgentID];ok&&seq<=old.sequence{return errHeartbeat}
 if h.store!=nil{
  ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel()
  if err=h.store.AcceptHeartbeat(ctx,b,session.generation,seq);err!=nil{return errHeartbeat}
 }
 h.records[b.AgentID]=heartbeatRecord{b,seq,now}
 f.reports[b.AgentID]=fixtureResourceReport{host:host,agent:agent,sequence:seq}
 return nil
}

func serveFixtureResources(f *fixtureResourceReports,c *tls.Conn)error{
 if c==nil{return errHeartbeat}
 // One-shot exchange: close the underlying connection even on errors.
 // A full matching ack is required; no reliance on TLS close_notify.
 defer c.NetConn().Close()
 if f==nil||f.heartbeats==nil||c.SetDeadline(time.Now().Add(fixtureWireTimeout))!=nil{return errHeartbeat}
 if c.Handshake()!=nil{return errHeartbeat}
 session,err:=f.heartbeats.beginSession(c);if err!=nil{return errHeartbeat}
 var challenge [17]byte
 challenge[0]=4
 if _,err:=rand.Read(challenge[1:]);err!=nil{return errHeartbeat}
 if err:=writeFixtureFrame(c,challenge[:]);err!=nil{return err}
 var frame [resourceFrameSize]byte
 if _,err:=io.ReadFull(c,frame[:]);err!=nil{return errHeartbeat}
 if frame[0]!=5||string(frame[1:17])!=string(challenge[1:]){return errHeartbeat}
 if err:=f.receiveCombined(c,session,binary.BigEndian.Uint64(frame[17:25]),decodeFixtureBudget(frame[25:57]),decodeFixtureBudget(frame[57:]));err!=nil{return err}
 frame[0]=6
 return writeFixtureFrame(c,frame[:])
}

func sendFixtureResources(c *tls.Conn,seq uint64,host,agent capacity.Budget)error{
 if c==nil{return errHeartbeat}
 defer c.NetConn().Close()
 if seq==0||!fixtureResourceBound(host)||!fixtureResourceBound(agent)||c.SetDeadline(time.Now().Add(fixtureWireTimeout))!=nil{return errHeartbeat}
 if c.Handshake()!=nil{return errHeartbeat}
 var challenge [17]byte
 if _,err:=io.ReadFull(c,challenge[:]);err!=nil||challenge[0]!=4{return errHeartbeat}
 var frame [resourceFrameSize]byte
 frame[0]=5;copy(frame[1:17],challenge[1:])
 binary.BigEndian.PutUint64(frame[17:25],seq)
 encodeFixtureBudget(frame[25:57],host);encodeFixtureBudget(frame[57:],agent)
 if err:=writeFixtureFrame(c,frame[:]);err!=nil{return err}
 frame[0]=6
 var ack [resourceFrameSize]byte
 if _,err:=io.ReadFull(c,ack[:]);err!=nil||ack!=frame{return errHeartbeat}
 return nil
}
