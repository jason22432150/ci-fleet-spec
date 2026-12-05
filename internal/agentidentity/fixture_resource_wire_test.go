package agentidentity

import (
 "crypto/tls"
 "encoding/binary"
 "io"
 "net"
 "testing"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/capacity"
)

func TestAgentResourceWire(t *testing.T){
 now:=time.Now().UTC().Truncate(time.Second)
 a,err:=newFixtureAuthority(now);if err!=nil{t.Fatal(err)}
 base,pin,err:=a.serverTLS(now);if err!=nil{t.Fatal(err)}
 reg:=NewRegistry()
 p,err:=NewPairing(reg,pin);if err!=nil{t.Fatal(err)}
 e,err:=newFixtureEnrollment(a,p,base.Certificates[0].Certificate[0]);if err!=nil{t.Fatal(err)}
 sc,err:=fixtureMutualServer(a,base,reg);if err!=nil{t.Fatal(err)}
 clients:=make([]*tls.Config,2)
 for j,id:=range []string{"agent-a","agent-b"}{
  pub,priv:=pairingKeys(t)
  i,err:=p.IssueApproved(id,"host-a",pub);if err!=nil{t.Fatal(err)}
  der,err:=e.redeemClientCertificate(i.Token,pub,pairingSign(t,i,priv));if err!=nil{t.Fatal(err)}
  clients[j],err=fixtureMutualClient(a.root.Raw,pin,der,priv);if err!=nil{t.Fatal(err)}
 }
 h:=newFixtureHeartbeats(reg)
 f:=newFixtureResourceReports(h)
 full:=capacity.Budget{Slots:4,Resources:capacity.Resources{CPU:8000,Memory:16384,Disk:65536}}
 lower:=full;lower.Slots=3
 exchange:=func(j int,seq uint64,want bool){
  t.Helper()
  l,r:=net.Pipe();defer l.Close();defer r.Close()
  done:=make(chan error,1)
  go func(){done<-serveFixtureResources(f,tls.Server(l,sc))}()
  b:=full;if j==1{b=lower}
  clientErr:=sendFixtureResources(tls.Client(r,clients[j]),seq,b,full)
  serverErr:=<-done
  if (clientErr==nil)!=want||(serverErr==nil)!=want{t.Fatal("resource wire",clientErr,serverErr)}
 }
 exchange(0,1,true);exchange(1,1,true)
 plan,err:=f.estimate();if err!=nil||plan.Total!=3{t.Fatal("shared estimate",plan,err)}
 original:=h.records["agent-a"];report:=f.reports["agent-a"]
 exchange(0,1,false)
 for _,name:=range []string{"wrong type","wrong challenge","truncated","over ceiling","negative","zero sequence"}{
  t.Run(name,func(t *testing.T){
   l,r:=net.Pipe();defer l.Close();defer r.Close()
   done:=make(chan error,1)
   go func(){done<-serveFixtureResources(f,tls.Server(l,sc))}()
   c:=tls.Client(r,clients[0])
   if err:=c.SetDeadline(time.Now().Add(fixtureWireTimeout));err!=nil{t.Fatal(err)}
   var challenge [17]byte
   if _,err:=io.ReadFull(c,challenge[:]);err!=nil{t.Fatal(err)}
   var frame [resourceFrameSize]byte
   frame[0]=5;copy(frame[1:17],challenge[1:]);binary.BigEndian.PutUint64(frame[17:25],2)
   encodeFixtureBudget(frame[25:57],full);encodeFixtureBudget(frame[57:],full)
   switch name{
   case "wrong type":frame[0]=2
   case "wrong challenge":frame[1]^=1
   case "over ceiling":binary.BigEndian.PutUint64(frame[25:33],5)
   case "negative":binary.BigEndian.PutUint64(frame[33:41],^uint64(0))
   case "zero sequence":binary.BigEndian.PutUint64(frame[17:25],0)
   }
   data:=frame[:];if name=="truncated"{data=data[:60]}
   if _,err:=c.Write(data);err!=nil{t.Fatal(err)}
   r.Close()
   if err:=<-done;err!=errHeartbeat{t.Fatal("malformed report accepted",err)}
   if h.records["agent-a"]!=original||f.reports["agent-a"]!=report{t.Fatal("partial commit")}
  })
 }
 exchange(0,2,true)
 if h.records["agent-a"].sequence!=2||f.reports["agent-a"].sequence!=2{t.Fatal("combined commit")}
 if err=reg.Revoke("agent-a");err!=nil{t.Fatal(err)}
 exchange(0,3,false)
 if _,err=f.estimate();err!=errHeartbeat{t.Fatal("revoked estimate")}
}
