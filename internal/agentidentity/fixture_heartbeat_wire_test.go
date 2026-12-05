package agentidentity

import (
 "crypto/tls"
 "encoding/binary"
 "io"
 "net"
 "testing"
 "time"
)

func TestAgentHeartbeatWire(t *testing.T){
 now:=time.Now().UTC().Truncate(time.Second)
 a,err:=newFixtureAuthority(now);if err!=nil{t.Fatal(err)}
 base,pin,err:=a.serverTLS(now);if err!=nil{t.Fatal(err)}
 reg:=NewRegistry()
 p,err:=NewPairing(reg,pin);if err!=nil{t.Fatal(err)}
 e,err:=newFixtureEnrollment(a,p,base.Certificates[0].Certificate[0]);if err!=nil{t.Fatal(err)}
 pub,priv:=pairingKeys(t)
 i,err:=p.IssueApproved("agent-a","host-a",pub);if err!=nil{t.Fatal(err)}
 der,err:=e.redeemClientCertificate(i.Token,pub,pairingSign(t,i,priv));if err!=nil{t.Fatal(err)}
 sc,err:=fixtureMutualServer(a,base,reg);if err!=nil{t.Fatal(err)}
 cc,err:=fixtureMutualClient(a.root.Raw,pin,der,priv);if err!=nil{t.Fatal(err)}
 h:=newFixtureHeartbeats(reg)
 exchange:=func(seq uint64,want bool){
  t.Helper()
  l,r:=net.Pipe();defer l.Close();defer r.Close()
  done:=make(chan error,1)
  go func(){done<-serveFixtureHeartbeat(h,tls.Server(l,sc));l.Close()}()
  clientErr:=sendFixtureHeartbeat(tls.Client(r,cc),seq)
  r.Close()
  serverErr:=<-done
  if (clientErr==nil)!=want||(serverErr==nil)!=want{t.Fatal("wire exchange",seq,clientErr,serverErr)}
 }
 exchange(1,true)
 exchange(1,false)
 exchange(2,true)
 if h.records["agent-a"].sequence!=2{t.Fatal("sequence mismatch")}
 for _,name:=range []string{"wrong challenge","wrong type","truncated","zero sequence"}{
 t.Run(name,func(t *testing.T){
  l,r:=net.Pipe();defer l.Close();defer r.Close()
  done:=make(chan error,1)
  go func(){done<-serveFixtureHeartbeat(h,tls.Server(l,sc));l.Close()}()
  c:=tls.Client(r,cc)
  if err:=c.SetDeadline(time.Now().Add(fixtureWireTimeout));err!=nil{t.Fatal(err)}
  var challenge [17]byte
  if _,err:=io.ReadFull(c,challenge[:]);err!=nil{t.Fatal(err)}
  var frame [heartbeatFrameSize]byte
  frame[0]=2;copy(frame[1:17],challenge[1:])
  binary.BigEndian.PutUint64(frame[17:],3)
  switch name{
  case "wrong challenge":frame[1]^=1
  case "wrong type":frame[0]=9
  case "zero sequence":binary.BigEndian.PutUint64(frame[17:],0)
  }
  data:=frame[:];if name=="truncated"{data=data[:10]}
  if _,err:=c.Write(data);err!=nil{t.Fatal(err)}
  r.Close()
  if err:=<-done;err!=errHeartbeat{t.Fatal("malformed frame accepted",err)}
  if h.records["agent-a"].sequence!=2{t.Fatal("malformed frame changed state")}
 })
 }
 exchange(3,true)
 if err=reg.Revoke("agent-a");err!=nil{t.Fatal(err)}
 exchange(4,false)
 if h.records["agent-a"].sequence!=3{t.Fatal("revoked heartbeat changed state")}
}
