package agentidentity

import (
 "crypto/tls"
 "testing"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/capacity"
)

func TestAgentResourceEstimate(t *testing.T){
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
 h:=newFixtureHeartbeats(reg);now=time.Now();h.clock=func()time.Time{return now}
 f:=newFixtureResourceReports(h)
 full:=capacity.Budget{Slots:4,Resources:capacity.Resources{CPU:8000,Memory:16384,Disk:65536}}
 lower:=full;lower.Slots=3
 deny:=func(){t.Helper();if _,err:=f.estimate();err!=errHeartbeat{t.Fatal("incomplete estimate accepted",err)}}
 deny()
 mutualHandshake(t,sc,clients[0],true,func(c *tls.Conn){
  if err:=f.receive(c,1,full,full);err!=errHeartbeat{t.Fatal("report without heartbeat")}
  if err:=h.receive(c,1);err!=nil{t.Fatal(err)}
  bad:=full;bad.Resources.CPU++
  if err:=f.receive(c,1,bad,full);err!=errHeartbeat{t.Fatal("over-ceiling report")}
  bad=full;bad.Verified=true
  if err:=f.receive(c,1,bad,full);err!=errHeartbeat{t.Fatal("self-verified report")}
  if err:=f.receive(c,1,full,full);err!=nil{t.Fatal(err)}
  if err:=f.receive(c,1,lower,full);err!=errHeartbeat{t.Fatal("duplicate report")}
 })
 deny()
 mutualHandshake(t,sc,clients[1],true,func(c *tls.Conn){
  if err:=h.receive(c,1);err!=nil{t.Fatal(err)}
  if err:=f.receive(c,1,lower,full);err!=nil{t.Fatal(err)}
  plan,err:=f.estimate();if err!=nil||plan.Total!=3||len(plan.Candidates)!=2{t.Fatal("shared host double count",plan,err)}
  if err:=h.receive(c,2);err!=nil{t.Fatal(err)}
  deny()
  if err:=f.receive(c,1,lower,full);err!=errHeartbeat{t.Fatal("old sequence report")}
  if err:=f.receive(c,2,lower,full);err!=nil{t.Fatal(err)}
  plan,err=f.estimate();if err!=nil||plan.Total!=3{t.Fatal("fresh estimate",err)}
  now=now.Add(heartbeatStale);deny()
  if err:=f.receive(c,2,lower,full);err!=errHeartbeat{t.Fatal("stale report")}
 })
 if err=reg.Revoke("agent-a");err!=nil{t.Fatal(err)}
 deny()
}
