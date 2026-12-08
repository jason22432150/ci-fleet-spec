package agentidentity

import (
 "crypto/ed25519"
 "crypto/rand"
 "sync"
 "sync/atomic"
 "testing"
 "time"
)

func pairingKeys(t *testing.T)(ed25519.PublicKey,ed25519.PrivateKey){
 t.Helper();pub,priv,err:=ed25519.GenerateKey(rand.Reader);if err!=nil{t.Fatal(err)};return pub,priv
}

func pairingSign(t *testing.T,i Invitation,key ed25519.PrivateKey)[]byte{
 t.Helper();msg,err:=i.ProofMessage();if err!=nil{t.Fatal(err)};return ed25519.Sign(key,msg)
}

func TestAgentPairingProofAndReplay(t *testing.T){
 r:=NewRegistry();p,err:=NewPairing(r,[32]byte{1});if err!=nil{t.Fatal(err)}
 pub,priv:=pairingKeys(t)
 i,err:=p.IssueApproved("agent-a","host-a",pub);if err!=nil{t.Fatal(err)}
 sig:=pairingSign(t,i,priv)
 got,err:=p.Redeem(i.Token,pub,sig);if err!=nil||got.AgentID!="agent-a"||got.HostID!="host-a"{t.Fatal("pairing failed",err)}
 if b,err:=r.ResolveVerifiedPeerKey(pub);err!=nil||b!=got{t.Fatal("binding missing")}
 if _,err=p.Redeem(i.Token,pub,sig);err!=ErrPairing{t.Fatal("replay accepted")}
 if err=r.Revoke("agent-a");err!=nil{t.Fatal(err)}
 i,err=p.IssueApproved("agent-b","host-b",pub);if err!=nil{t.Fatal(err)}
 if _,err=p.Redeem(i.Token,pub,pairingSign(t,i,priv));err!=ErrPairing{t.Fatal("revoked key enrolled")}
}

func TestAgentPairingRejectsInvalidProof(t *testing.T){
 for _,name:=range []string{"wrong key","wrong signature","wrong controller","wrong host","expired","clock rollback"}{
 t.Run(name,func(t *testing.T){
  now:=time.Now();r:=NewRegistry();p,err:=newPairing(r,[32]byte{1},func()time.Time{return now});if err!=nil{t.Fatal(err)}
  pub,priv:=pairingKeys(t)
  i,err:=p.IssueApproved("agent-a","host-a",pub);if err!=nil{t.Fatal(err)}
  original:=i;good:=pairingSign(t,i,priv)
  attemptKey:=pub;sig:=good
  switch name{
  case "wrong key":attemptKey,priv=pairingKeys(t);sig=pairingSign(t,i,priv)
  case "wrong signature":sig=append([]byte(nil),good...);sig[0]^=1
  case "wrong controller":i.ControllerPin=[32]byte{2};sig=pairingSign(t,i,priv)
  case "wrong host":i.HostID="host-b";sig=pairingSign(t,i,priv)
  case "expired":now=now.Add(pairingLifetime)
  case "clock rollback":now=now.Add(-time.Second)
  }
  if _,err=p.Redeem(original.Token,attemptKey,sig);err!=ErrPairing{t.Fatal("invalid proof accepted")}
  if _,err=r.ResolveVerifiedPeerKey(pub);err!=ErrIdentity{t.Fatal("invalid proof created binding")}
  if name!="clock rollback"{if _,err=p.Redeem(original.Token,pub,good);err!=ErrPairing{t.Fatal("consumed token reused")}}
 })
 }
}

func TestAgentPairingConcurrentRedeem(t *testing.T){
 p,err:=NewPairing(NewRegistry(),[32]byte{1});if err!=nil{t.Fatal(err)}
 pub,priv:=pairingKeys(t);i,err:=p.IssueApproved("agent-a","host-a",pub);if err!=nil{t.Fatal(err)}
 sig:=pairingSign(t,i,priv)
 var wg sync.WaitGroup;var accepted atomic.Int32
 for j:=0;j<32;j++{wg.Add(1);go func(){defer wg.Done()
  _,err:=p.Redeem(i.Token,pub,sig);if err==nil{accepted.Add(1)}else if err!=ErrPairing{t.Error(err)}
 }()}
 wg.Wait();if accepted.Load()!=1{t.Fatal("one-time gate failed",accepted.Load())}
}

func TestAgentPairingBounds(t *testing.T){
 now:=time.Now();r:=NewRegistry();p,err:=newPairing(r,[32]byte{1},func()time.Time{return now});if err!=nil{t.Fatal(err)}
 pub,_:=pairingKeys(t)
 for j:=0;j<maxPendingPairings;j++{if _,err=p.IssueApproved("agent-a","host-a",pub);err!=nil{t.Fatal(err)}}
 if _,err=p.IssueApproved("agent-a","host-a",pub);err!=ErrPairing{t.Fatal("unbounded issuance")}
 now=now.Add(pairingLifetime)
 if _,err=p.IssueApproved("agent-a","host-a",pub);err!=nil||len(p.pending)!=1{t.Fatal("expired entries not pruned",err)}
 if _,err=NewPairing(r,[32]byte{});err!=ErrPairing{t.Fatal("missing pin accepted")}
 if _,err=NewPairing(nil,[32]byte{1});err!=ErrPairing{t.Fatal("missing registry accepted")}
 if _,err=p.IssueApproved("../agent","host-a",pub);err!=ErrPairing{t.Fatal("invalid id")}
}
