package agentidentity

import (
 "crypto/tls"
 "net"
 "testing"
 "time"
)

func mutualHandshake(t *testing.T,sc,cc *tls.Config,want bool,check func(*tls.Conn)){
 t.Helper()
 l,r:=net.Pipe();defer l.Close();defer r.Close()
 deadline:=time.Now().Add(5*time.Second)
 if err:=l.SetDeadline(deadline);err!=nil{t.Fatal(err)}
 if err:=r.SetDeadline(deadline);err!=nil{t.Fatal(err)}
 server,client:=tls.Server(l,sc),tls.Client(r,cc)
 done:=make(chan error,1)
 go func(){done<-server.Handshake()}()
 clientErr:=client.Handshake()
 if clientErr!=nil{_ = r.Close()}
 serverErr:=<-done
 if !want{
  if serverErr==nil&&clientErr==nil{t.Fatal("unexpected mutual authentication")}
  return
 }
 if serverErr!=nil||clientErr!=nil{t.Fatal("mutual handshake failed",serverErr,clientErr)}
 if check!=nil{check(server)}
}

func TestAgentMutualTLS(t *testing.T){
 for _,name:=range []string{"trusted","missing client","unregistered","revoked","wrong host","wrong CA","expired","wrong server pin","server certificate as client","revoke established"}{
 t.Run(name,func(t *testing.T){
 now:=time.Now().UTC().Truncate(time.Second)
 a,err:=newFixtureAuthority(now);if err!=nil{t.Fatal(err)}
 base,pin,err:=a.serverTLS(now);if err!=nil{t.Fatal(err)}
 reg:=NewRegistry()
 p,err:=NewPairing(reg,pin);if err!=nil{t.Fatal(err)}
 e,err:=newFixtureEnrollment(a,p,base.Certificates[0].Certificate[0]);if err!=nil{t.Fatal(err)}
 pub,priv:=pairingKeys(t)
 i,err:=p.IssueApproved("agent-a","host-a",pub);if err!=nil{t.Fatal(err)}
 der,err:=e.redeemClientCertificate(i.Token,pub,pairingSign(t,i,priv));if err!=nil{t.Fatal(err)}
 binding,err:=reg.ResolveVerifiedPeerKey(pub);if err!=nil{t.Fatal(err)}
 switch name{
 case "unregistered":reg=NewRegistry()
 case "revoked":if err=reg.Revoke("agent-a");err!=nil{t.Fatal(err)}
 case "wrong host":binding.HostID="host-b";der,err=a.issueAgentLeaf(binding,pub,now)
 case "wrong CA":
  other,er:=newFixtureAuthority(now);if er!=nil{t.Fatal(er)}
  der,err=other.issueAgentLeaf(binding,pub,now)
 case "wrong server pin":pin[0]^=1
 }
 if err!=nil{t.Fatal(err)}
 sc,err:=fixtureMutualServer(a,base,reg);if err!=nil{t.Fatal(err)}
 cc,err:=fixtureMutualClient(a.root.Raw,pin,der,priv);if err!=nil{t.Fatal(err)}
 switch name{
 case "missing client":cc.Certificates=nil
 case "expired":sc.Time=func()time.Time{return now.Add(6*time.Minute)}
 case "server certificate as client":cc.Certificates=base.Certificates
 }
 want:=name=="trusted"||name=="revoke established"
 mutualHandshake(t,sc,cc,want,func(conn *tls.Conn){
  b,err:=authorizeFixtureConnection(reg,conn);if err!=nil||b.AgentID!="agent-a"||b.HostID!="host-a"{t.Fatal("authenticated binding",err)}
  if name=="revoke established"{
   if err=reg.Revoke(b.AgentID);err!=nil{t.Fatal(err)}
   if _,err=authorizeFixtureConnection(reg,conn);err!=errFixtureTLS{t.Fatal("revoked connection authorized")}
  }
 })
 })
 }
}
