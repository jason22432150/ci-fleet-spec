package agentidentity

import (
 "crypto/tls"
 "testing"
 "time"
)

func TestAgentSessionFencing(t *testing.T){
 now:=time.Now().UTC().Truncate(time.Second)
 a,err:=newFixtureAuthority(now);if err!=nil{t.Fatal(err)}
 base,pin,err:=a.serverTLS(now);if err!=nil{t.Fatal(err)}
 reg:=NewRegistry()
 p,err:=NewPairing(reg,pin);if err!=nil{t.Fatal(err)}
 e,err:=newFixtureEnrollment(a,p,base.Certificates[0].Certificate[0]);if err!=nil{t.Fatal(err)}
 pub,priv:=pairingKeys(t)
 invitation,err:=p.IssueApproved("agent-a","host-a",pub);if err!=nil{t.Fatal(err)}
 der,err:=e.redeemClientCertificate(invitation.Token,pub,pairingSign(t,invitation,priv));if err!=nil{t.Fatal(err)}
 sc,err:=fixtureMutualServer(a,base,reg);if err!=nil{t.Fatal(err)}
 cc,err:=fixtureMutualClient(a.root.Raw,pin,der,priv);if err!=nil{t.Fatal(err)}
 h:=newFixtureHeartbeats(reg)
 open:=func()(*tls.Conn,heartbeatSession){
  t.Helper()
  var conn *tls.Conn
  var session heartbeatSession
  mutualHandshake(t,sc,cc,true,func(c *tls.Conn){
   conn=c
   session,err=h.beginSession(c)
   if err!=nil{t.Fatal("begin session",err)}
  })
  return conn,session
 }
 first,old:=open()
 second,current:=open()
 if old.generation!=1||current.generation!=2{t.Fatal("generation did not advance")}
 if err=h.receiveSession(first,old,1);err!=errHeartbeat{t.Fatal("superseded session accepted")}
 if err=h.receiveSession(second,current,1);err!=nil{t.Fatal("current session rejected",err)}
 if h.records["agent-a"].sequence!=1{t.Fatal("current heartbeat missing")}
 third,reconnected:=open()
 if reconnected.generation!=3{t.Fatal("reconnect generation")}
 if err=h.receiveSession(third,reconnected,1);err!=errHeartbeat{t.Fatal("replayed sequence accepted after reconnect")}
 if err=h.receiveSession(third,reconnected,2);err!=nil{t.Fatal("monotonic reconnect rejected",err)}
 if h.records["agent-a"].sequence!=2{t.Fatal("reconnect sequence not retained")}
 if err=reg.Revoke("agent-a");err!=nil{t.Fatal(err)}
 if err=h.receiveSession(third,reconnected,3);err!=errHeartbeat{t.Fatal("revoked session accepted")}
 if _,err=h.beginSession(third);err!=errHeartbeat{t.Fatal("revoked reconnect accepted")}

 // A fresh Controller registry has no trusted binding. Old certificates
 // must fail closed rather than silently restoring an Agent identity.
 restarted:=NewRegistry()
 restartedServer,err:=fixtureMutualServer(a,base,restarted);if err!=nil{t.Fatal(err)}
 mutualHandshake(t,restartedServer,cc,false,nil)
}
