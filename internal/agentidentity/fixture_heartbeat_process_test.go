package agentidentity

import (
 "bytes"
 "context"
 "crypto/ed25519"
 "crypto/tls"
 "encoding/json"
 "io"
 "net"
 "os"
 "os/exec"
 "sync"
 "testing"
 "time"
)

// Only synthetic credentials travel through the owned child's stdin.
// Never use a real Agent identity, private key file or environment secret.
type processHeartbeatInput struct{
 Address string
 Root []byte
 Pin [32]byte
 Certificate []byte
 PrivateKey []byte
 Sequence uint64
}

func TestAgentHeartbeatProcessHelper(t *testing.T){
 if os.Getenv("CIFLEET_HEARTBEAT_TEST_CHILD")!="1"{return}
 if os.Getenv("CI")!="true"||os.Getenv("GITHUB_ACTIONS")!="true"{os.Exit(20)}
 raw,err:=io.ReadAll(io.LimitReader(os.Stdin,32769))
 if err!=nil||len(raw)>32768{os.Exit(21)}
 var in processHeartbeatInput
 if json.Unmarshal(raw,&in)!=nil{os.Exit(21)}
 host,port,err:=net.SplitHostPort(in.Address)
 if err!=nil||host!="127.0.0.1"||port==""{os.Exit(21)}
 cfg,err:=fixtureMutualClient(in.Root,in.Pin,in.Certificate,ed25519.PrivateKey(in.PrivateKey))
 if err!=nil{os.Exit(22)}
 conn,err:=net.DialTimeout("tcp4",in.Address,3*time.Second)
 if err!=nil{os.Exit(23)}
 if sendFixtureHeartbeat(tls.Client(conn,cfg),in.Sequence)!=nil{os.Exit(24)}
 os.Exit(0)
}

func TestAgentHeartbeatTwoProcesses(t *testing.T){
 if os.Getenv("CI")!="true"||os.Getenv("GITHUB_ACTIONS")!="true"{
  t.Skip("disposable hosted process fixture only")
 }
 now:=time.Now().UTC().Truncate(time.Second)
 a,err:=newFixtureAuthority(now);if err!=nil{t.Fatal(err)}
 base,pin,err:=a.serverTLS(now);if err!=nil{t.Fatal(err)}
 reg:=NewRegistry()
 p,err:=NewPairing(reg,pin);if err!=nil{t.Fatal(err)}
 enrollment,err:=newFixtureEnrollment(a,p,base.Certificates[0].Certificate[0]);if err!=nil{t.Fatal(err)}
 sc,err:=fixtureMutualServer(a,base,reg);if err!=nil{t.Fatal(err)}
 listener,err:=net.ListenTCP("tcp4",&net.TCPAddr{IP:net.IPv4(127,0,0,1)})
 if err!=nil{t.Fatal(err)}
 defer listener.Close()
 if err=listener.SetDeadline(time.Now().Add(25*time.Second));err!=nil{t.Fatal(err)}
 h:=newFixtureHeartbeats(reg)
 inputs:=make([]processHeartbeatInput,2)
 ids:=[]string{"agent-a","agent-b"}
 for j,id:=range ids{
  pub,priv:=pairingKeys(t)
  i,err:=p.IssueApproved(id,"host-a",pub);if err!=nil{t.Fatal(err)}
  der,err:=enrollment.redeemClientCertificate(i.Token,pub,pairingSign(t,i,priv));if err!=nil{t.Fatal(err)}
  inputs[j]=processHeartbeatInput{listener.Addr().String(),a.root.Raw,pin,der,priv,1}
 }
 ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second);defer cancel()
 round:=func(in []processHeartbeatInput,want []bool){
  t.Helper()
  // Fixed accept budget; close listener on failure so no abandoned accept.
  serverDone:=make(chan error,len(in))
  acceptDone:=make(chan error,1)
  go func(){
   var wg sync.WaitGroup
   defer wg.Wait()
   for range in{
    c,err:=listener.AcceptTCP();if err!=nil{acceptDone<-err;return}
    wg.Add(1);go func(c *net.TCPConn){defer wg.Done();serverDone<-serveFixtureHeartbeat(h,tls.Server(c,sc))}(c)
   }
   acceptDone<-nil
  }()
  childDone:=make(chan bool,len(in))
  for j,input:=range in{
   raw,err:=json.Marshal(input);if err!=nil{t.Fatal("fixture encoding")}
   cmd:=exec.CommandContext(ctx,os.Args[0],"-test.run=^TestAgentHeartbeatProcessHelper$")
   cmd.Env=append(os.Environ(),"CIFLEET_HEARTBEAT_TEST_CHILD=1")
   cmd.Stdin=bytes.NewReader(raw)
   // No child output containing credentials is ever published.
   cmd.Stdout=io.Discard;cmd.Stderr=io.Discard
   go func(c *exec.Cmd,w bool){
    err:=c.Run()
    if w{childDone<- (err==nil);return}
    ex,ok:=err.(*exec.ExitError);childDone<- (ok&&ex.ExitCode()==24)
   }(cmd,want[j])
  }
  for range in{if !<-childDone{listener.Close();t.Fatal("unexpected child outcome")}}
  if err:=<-acceptDone;err!=nil{t.Fatal("loopback accept failed")}
  accepted:=0
  for range in{if <-serverDone==nil{accepted++}}
  expected:=0;for _,w:=range want{if w{expected++}}
  if accepted!=expected{t.Fatal("unexpected server acceptance count")}
 }
 round(inputs,[]bool{true,true})
 for _,id:=range ids{
  if s,err:=h.status(id);err!=nil||s!="online"{t.Fatal("agent status",id,s,err)}
 }
 if h.records["agent-a"].sequence!=1||h.records["agent-b"].sequence!=1{t.Fatal("identity collision")}
 if err=reg.Revoke("agent-a");err!=nil{t.Fatal(err)}
 inputs[0].Sequence=2;inputs[1].Sequence=2
 round(inputs,[]bool{false,true})
 if h.records["agent-a"].sequence!=1||h.records["agent-b"].sequence!=2{t.Fatal("revocation isolation")}
 if s,err:=h.status("agent-a");err!=nil||s!="revoked"{t.Fatal("revocation status")}
 if s,err:=h.status("agent-b");err!=nil||s!="online"{t.Fatal("peer status")}
}
