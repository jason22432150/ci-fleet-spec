package agentidentity

import (
 "context"
 "crypto/ed25519"
 "crypto/rand"
 "crypto/tls"
 "encoding/json"
 "io"
 "net"
 "os"
 "os/exec"
 "bytes"
 "time"
 "sync"

 "github.com/jason22432150/ci-fleet-spec/internal/capacity"
)

// Only disposable test credentials. Never print or persist this envelope.
type executableHeartbeatInput struct{
 Address string
 Root []byte
 Pin [32]byte
 Certificate []byte
 PrivateKey []byte
 Sequence uint64
 HostBudget capacity.Budget
 AgentBudget capacity.Budget
}

// RunHostedHeartbeatExecutable is a bounded synthetic fixture entrypoint,
// not a production service. Controller spawns only its own executable.
func RunHostedHeartbeatExecutable(args []string,in io.Reader,out io.Writer)error{
 if os.Getenv("CI")!="true"||os.Getenv("GITHUB_ACTIONS")!="true"||len(args)!=1{return errHeartbeat}
 switch args[0]{
 case "--agent","--agent-resources":
  raw,err:=io.ReadAll(io.LimitReader(in,32769))
  if err!=nil||len(raw)>32768{return errHeartbeat}
  var v executableHeartbeatInput
  if json.Unmarshal(raw,&v)!=nil{return errHeartbeat}
  host,port,err:=net.SplitHostPort(v.Address)
  if err!=nil||host!="127.0.0.1"||port==""{return errHeartbeat}
  cfg,err:=fixtureMutualClient(v.Root,v.Pin,v.Certificate,ed25519.PrivateKey(v.PrivateKey));if err!=nil{return errHeartbeat}
  c,err:=net.DialTimeout("tcp4",v.Address,3*time.Second);if err!=nil{return errHeartbeat}
  if args[0]=="--agent-resources"{return sendFixtureResources(tls.Client(c,cfg),v.Sequence,v.HostBudget,v.AgentBudget)}
  return sendFixtureHeartbeat(tls.Client(c,cfg),v.Sequence)
 case "--controller":
  return runHostedHeartbeatController(out,false)
 case "--controller-resources":
  return runHostedHeartbeatController(out,true)
 default:return errHeartbeat
 }
}

func runHostedHeartbeatController(out io.Writer,resources bool)error{
 if out==nil{return errHeartbeat}
 now:=time.Now().UTC().Truncate(time.Second)
 a,err:=newFixtureAuthority(now);if err!=nil{return errHeartbeat}
 base,pin,err:=a.serverTLS(now);if err!=nil{return errHeartbeat}
 reg:=NewRegistry()
 p,err:=NewPairing(reg,pin);if err!=nil{return errHeartbeat}
 e,err:=newFixtureEnrollment(a,p,base.Certificates[0].Certificate[0]);if err!=nil{return errHeartbeat}
 sc,err:=fixtureMutualServer(a,base,reg);if err!=nil{return errHeartbeat}
 listener,err:=net.ListenTCP("tcp4",&net.TCPAddr{IP:net.IPv4(127,0,0,1)});if err!=nil{return errHeartbeat}
 defer listener.Close()
 if listener.SetDeadline(time.Now().Add(20*time.Second))!=nil{return errHeartbeat}
 ctx,cancel:=context.WithTimeout(context.Background(),25*time.Second);defer cancel()
 exe,err:=os.Executable();if err!=nil{return errHeartbeat}
 h:=newFixtureHeartbeats(reg)
 reports:=newFixtureResourceReports(h)
 full:=capacity.Budget{Slots:4,Resources:capacity.Resources{CPU:8000,Memory:16384,Disk:65536}}
 agentMode:="--agent";if resources{agentMode="--agent-resources"}
 inputs:=make([]executableHeartbeatInput,2)
 for j,id:=range []string{"agent-a","agent-b"}{
  pub,priv,err:=ed25519.GenerateKey(rand.Reader);if err!=nil{return errHeartbeat}
  i,err:=p.IssueApproved(id,"host-a",pub);if err!=nil{return errHeartbeat}
  msg,err:=i.ProofMessage();if err!=nil{return errHeartbeat}
  der,err:=e.redeemClientCertificate(i.Token,pub,ed25519.Sign(priv,msg));if err!=nil{return errHeartbeat}
  host:=full;if j==1{host.Slots=3}
  inputs[j]=executableHeartbeatInput{Address:listener.Addr().String(),Root:a.root.Raw,Pin:pin,Certificate:der,PrivateKey:priv,Sequence:1,HostBudget:host,AgentBudget:full}
 }
 // All workers joined even on failure. Fixed connection budget, no retries.
 round:=func(wantA bool)error{
  var wg sync.WaitGroup
  server:=make(chan error,2)
  accept:=make(chan error,1)
  children:=make(chan bool,2)
  wg.Add(1)
  go func(){
   defer wg.Done()
   var connections sync.WaitGroup
   defer connections.Wait()
   for j:=0;j<2;j++{
    c,err:=listener.AcceptTCP();if err!=nil{accept<-err;return}
    connections.Add(1)
    go func(c *net.TCPConn){defer connections.Done();if resources{server<-serveFixtureResources(reports,tls.Server(c,sc))}else{server<-serveFixtureHeartbeat(h,tls.Server(c,sc))}}(c)
   }
   accept<-nil
  }()
  for j,v:=range inputs{
   raw,err:=json.Marshal(v)
   if err!=nil{listener.Close();cancel();wg.Wait();return errHeartbeat}
   cmd:=exec.CommandContext(ctx,exe,agentMode)
   cmd.Env=os.Environ()
   cmd.Stdin=bytes.NewReader(raw)
   cmd.Stdout=io.Discard;cmd.Stderr=io.Discard
   want:=j==1||wantA
   wg.Add(1)
   go func(){defer wg.Done()
    err:=cmd.Run()
    if want{children<- (err==nil);return}
    ex,ok:=err.(*exec.ExitError);children<- (ok&&ex.ExitCode()==1)
   }()
  }
  wg.Wait()
  if <-accept!=nil{return errHeartbeat}
  for j:=0;j<2;j++{if !<-children{return errHeartbeat}}
  n:=0;for j:=0;j<2;j++{if <-server==nil{n++}}
  if wantA&&n!=2||!wantA&&n!=1{return errHeartbeat}
  return nil
 }
 if round(true)!=nil{return errHeartbeat}
 if h.records["agent-a"].sequence!=1||h.records["agent-b"].sequence!=1{return errHeartbeat}
 var estimated *int64
 if resources{plan,err:=reports.estimate();if err!=nil||plan.Total!=3{return errHeartbeat};estimated=&plan.Total}
 if reg.Revoke("agent-a")!=nil{return errHeartbeat}
 inputs[0].Sequence=2;inputs[1].Sequence=2
 if round(false)!=nil{return errHeartbeat}
 if h.records["agent-a"].sequence!=1||h.records["agent-b"].sequence!=2{return errHeartbeat}
 if resources{if _,err:=reports.estimate();err!=errHeartbeat{return errHeartbeat};if reports.reports["agent-a"].sequence!=1||reports.reports["agent-b"].sequence!=2{return errHeartbeat}}
 sa,err:=h.status("agent-a");if err!=nil||sa!="revoked"{return errHeartbeat}
 sb,err:=h.status("agent-b");if err!=nil||sb!="online"{return errHeartbeat}
 return json.NewEncoder(out).Encode(struct{
  Phase string `json:"phase"`
  AgentA string `json:"agent_a"`
  AgentB string `json:"agent_b"`
  AdmissionAllowed bool `json:"admission_allowed"`
  InitialEstimatedSlots *int64 `json:"initial_estimated_slots,omitempty"`
 }{"fixture_complete",sa,sb,false,estimated})
}
