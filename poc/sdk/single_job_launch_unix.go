//go:build darwin || linux

package sdk

import (
 "context"
 "errors"
 "io"
 "os"
 "strings"
 "time"
)

// Trusted, synchronous controller dependency. Must consume the complete LF
// frame through EOF, honor the context, and not retain the reader or secret.
// This callback contract does NOT prove native process creation/readiness.
// No actual process launcher or live CLI is connected in this step.
type jobHandoffConsumer func(context.Context,io.Reader)error

type countedJobHandoff struct{
 reader io.Reader
 count int
 eof bool
}
func(r *countedJobHandoff)Read(b []byte)(int,error){
 n,err:=r.reader.Read(b)
 r.count+=n
 if err==io.EOF{r.eof=true}
 return n,err
}

// One bounded anonymous pipe transfer. Close on callback exit even if it
// returns early, so a blocked writer cannot leak. The callback is trusted
// to return; the deadlines bound I/O, not arbitrary callback execution.
func deliverJobHandoff(ctx context.Context,value string,consume jobHandoffConsumer)error{
 deny:=errors.New("credential handoff outcome unknown")
 if ctx.Err()!=nil || !validJobJIT(value) || consume==nil{return deny}
 bounded,cancel:=context.WithTimeout(ctx,10*time.Second)
 defer cancel()
 rd,wr,err:=os.Pipe()
 if err!=nil{return deny}
 defer rd.Close();defer wr.Close()
 deadline,_:=bounded.Deadline()
 if rd.SetReadDeadline(deadline)!=nil || wr.SetWriteDeadline(deadline)!=nil{return deny}
 done:=make(chan error,1)
 go func(){
  n,err:=io.WriteString(wr,value+"\n")
  closeErr:=wr.Close()
  if err!=nil || closeErr!=nil || n!=len(value)+1{done<-deny;return}
  done<-nil
 }()
 reader:=&countedJobHandoff{reader:rd}
 consumeErr:=consume(bounded,reader)
 _=rd.Close()
 writeErr:=<-done
 if consumeErr!=nil || writeErr!=nil || bounded.Err()!=nil || reader.count!=len(value)+1 || !reader.eof{return deny}
 return nil
}

// Serialized controller only. The exact memory-only credential returned by
// JIT issuance must match its original journal, acquisition gate and probe.
// Persist launch intent before handing any bytes to the trusted consumer.
// On any attempted handoff, burn the credential; never retry, reopen or kill.
// A successful transfer is NOT native launch evidence and never enables ACK.
func handoffSingleJobJournaled(ctx context.Context,j *jobJournal,p *singleJobProbe,g *singleJobTransport,sha string,credential *jobJITCredential,consume jobHandoffConsumer,approved bool)error{
 deny:=errors.New("job handoff denied or outcome unknown; retain reservation")
 if j==nil || p==nil || g==nil || credential==nil || consume==nil || !approved{return deny}
 j.mu.Lock();defer j.mu.Unlock()
 n:=j.record
 if ctx.Err()!=nil || j.failed || n.Phase!="jit_verified" ||
  !n.APICreation || !n.SetAPIVerified || !n.DispatchAPIVerified || !n.JITAPIVerified ||
  n.HandoffDelivered || n.RepositoryID!=jobProbeRepoID || n.RunnerID<=0 ||
  !jobProbeLabel.MatchString(n.Label) || !jobSHA.MatchString(sha) ||
  !j.identity(p,g,sha) || !g.acquisitionConfirmed(p) || p.started || p.completed ||
  n.RequestID!=p.requestID || n.MessageID!=p.admissionMessageID ||
  n.RunnerID!=p.runnerID || p.runnerName!="fleet-p00-jit-"+strings.TrimPrefix(n.Label,"ci-fleet-p00-job-") ||
  credential!=j.credential || credential.journal!=j || credential.probe!=p || credential.gate!=g ||
  credential.runnerID!=n.RunnerID || !validJobJIT(credential.value){return deny}
 // API-backed creation requires an independently selected fresh stage.
 // This is not yet a launch authorization or authenticated launcher.
 if n.SessionRequired || n.NativeBinding!=nil{
  if !j.nativeStageReadyLocked(){return deny}
 }
 value:=credential.value
 credential.discard()
 j.credential=nil
 success:=false
 defer func(){if !success{p.quarantined=true}}()
 n.Phase="launch_intent"
 if j.write(n)!=nil{return deny}
 if deliverJobHandoff(ctx,value,consume)!=nil{return deny}
 n=j.record;n.Phase="handoff_delivered";n.HandoffDelivered=true
 if j.write(n)!=nil{return deny}
 success=true
 return nil
}
