package agentidentity

import (
 "crypto/tls"
 "testing"
 "time"
)

func TestAgentHeartbeatLifecycle(t *testing.T){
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
 now=time.Now()
 h.clock=func()time.Time{return now}
 expect:=func(want string){t.Helper();got,err:=h.status("agent-a");if err!=nil||got!=want{t.Fatal("status",got,want,err)}}
 expect("unknown")
 if err=h.receive(nil,1);err!=errHeartbeat{t.Fatal("nil connection")}
 mutualHandshake(t,sc,cc,true,func(c *tls.Conn){
  if err=h.receive(c,1);err!=nil{t.Fatal(err)}
  expect("online")
  now=now.Add(heartbeatStale)
  expect("stale")
  if err=h.receive(c,1);err!=errHeartbeat{t.Fatal("duplicate accepted")}
  expect("stale")
  now=now.Add(heartbeatOffline-heartbeatStale)
  expect("offline")
  if err=h.receive(c,2);err!=nil{t.Fatal(err)}
  expect("online")
  now=now.Add(-time.Second)
  if err=h.receive(c,3);err!=errHeartbeat{t.Fatal("rollback accepted")}
  now=now.Add(time.Second)
  if err=reg.Revoke("agent-a");err!=nil{t.Fatal(err)}
  expect("revoked")
  if err=h.receive(c,3);err!=errHeartbeat{t.Fatal("revoked heartbeat accepted")}
 })
}
