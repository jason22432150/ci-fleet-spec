package agentidentity

import (
 "crypto/ed25519"
 "crypto/rand"
 "fmt"
 "sync"
 "sync/atomic"
 "testing"
)

func newKey(t *testing.T)ed25519.PublicKey{
 t.Helper();p,_,err:=ed25519.GenerateKey(rand.Reader);if err!=nil{t.Fatal(err)};return p
}

func TestAgentIdentityBinding(t *testing.T){
 r:=NewRegistry();a,b,unknown:=newKey(t),newKey(t),newKey(t)
 first,err:=r.RegisterApproved("agent-a","host-a",a)
 if err!=nil||first.AgentID!="agent-a"||first.HostID!="host-a"||len(first.KeyFingerprint)!=64||first.Revoked{t.Fatal("first binding",err)}
 second,err:=r.RegisterApproved("agent-b","host-a",b)
 if err!=nil||second.KeyFingerprint==first.KeyFingerprint{t.Fatal("second binding",err)}
 for _,tc:=range []struct{id,host string;key ed25519.PublicKey}{
 {"agent-a","host-b",unknown},{"agent-c","host-b",a},{"agent-c","../host",unknown},
 {"Agent-c","host-a",unknown},{"","host-a",unknown},{"agent-c","host-a",nil},
 }{if got,err:=r.RegisterApproved(tc.id,tc.host,tc.key);err!=ErrIdentity||got!=(Binding{}){t.Fatal("invalid enrollment accepted")}}
 for _,key:=range []ed25519.PublicKey{unknown,nil}{if got,err:=r.ResolveVerifiedPeerKey(key);err!=ErrIdentity||got!=(Binding{}){t.Fatal("unregistered key accepted")}}
 copyA:=append(ed25519.PublicKey(nil),a...)
 a[0]^=1
 if got,err:=r.ResolveVerifiedPeerKey(copyA);err!=nil||got!=first{t.Fatal("binding changed",err)}
 if _,err:=r.ResolveVerifiedPeerKey(a);err!=ErrIdentity{t.Fatal("mutated key accepted")}
 if err=r.Revoke("agent-a");err!=nil{t.Fatal(err)}
 if err=r.Revoke("agent-a");err!=nil{t.Fatal("revoke not idempotent")}
 if _,err=r.ResolveVerifiedPeerKey(copyA);err!=ErrIdentity{t.Fatal("revoked key accepted")}
 if _,err=r.RegisterApproved("agent-c","host-b",copyA);err!=ErrIdentity{t.Fatal("revoked key reused")}
 if _,err=r.RegisterApproved("agent-a","host-a",unknown);err!=ErrIdentity{t.Fatal("revoked identity reused")}
 if got,err:=r.ResolveVerifiedPeerKey(b);err!=nil||got!=second{t.Fatal("unrelated identity affected")}
 if err=r.Revoke("missing");err!=ErrIdentity{t.Fatal("unknown revoke")}
}

func TestAgentIdentityConcurrentEnrollment(t *testing.T){
 r:=NewRegistry();key:=newKey(t)
 var wg sync.WaitGroup
 var accepted atomic.Int32
 for i:=0;i<32;i++{wg.Add(1);go func(i int){defer wg.Done()
  _,err:=r.RegisterApproved(fmt.Sprintf("agent-%d",i),"host-a",key)
  if err==nil{accepted.Add(1)}else if err!=ErrIdentity{t.Error(err)}
 }(i)}
 wg.Wait()
 if accepted.Load()!=1{t.Fatal("expected exactly one enrollment",accepted.Load())}
 b,err:=r.ResolveVerifiedPeerKey(key);if err!=nil{t.Fatal(err)}
 if err=r.Revoke(b.AgentID);err!=nil{t.Fatal(err)}
 if _,err=r.ResolveVerifiedPeerKey(key);err!=ErrIdentity{t.Fatal("revoked peer accepted")}
}

func TestAgentIdentityUninitialized(t *testing.T){
 key:=newKey(t)
 for _,r:=range []*Registry{nil,&Registry{}}{
  if _,err:=r.RegisterApproved("a","h",key);err!=ErrIdentity{t.Fatal("uninitialized register")}
  if _,err:=r.ResolveVerifiedPeerKey(key);err!=ErrIdentity{t.Fatal("uninitialized resolve")}
  if err:=r.Revoke("a");err!=ErrIdentity{t.Fatal("uninitialized revoke")}
 }
}
