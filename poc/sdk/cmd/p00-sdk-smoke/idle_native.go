package main

import (
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "io"
 "os"
 "os/exec"
 "regexp"
 "runtime"
 "time"
)

var idleHelperPath=regexp.MustCompile(`^/Users/cifleet/p00-runner\.[A-Za-z0-9]{8}/p00-native-idle$`)

func idleCommand(ctx context.Context,helper,mode string)*exec.Cmd{
 cmd:=exec.CommandContext(ctx,"/usr/bin/sudo","-n","-H","-u","cifleet","/usr/bin/env","-i","HOME=/Users/cifleet","USER=cifleet","LOGNAME=cifleet","PATH=/usr/bin:/bin:/usr/sbin:/sbin",helper,mode)
 cmd.Env=[]string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin"}
 cmd.Stderr=io.Discard
 cmd.WaitDelay=5*time.Second
 return cmd
}

func runLocalIdleJIT(ctx context.Context,appID,key,helper string)error{
 if runtime.GOOS!="darwin" || runtime.GOARCH!="amd64" || os.Getuid()==0 || !idleHelperPath.MatchString(helper){return errors.New("idle probe requires macOS x64 management account and exact staged helper path")}
 // Preflight is credential-free and must finish before any remote mutation.
 cmd:=idleCommand(ctx,helper,"-idle-prepare")
 raw,err:=cmd.Output()
 if err!=nil || string(raw)!="{\"prepared\":true}\n"{return errors.New("native preparation failed; no remote resources created; retain stage")}
 return runLocalJITMode(ctx,appID,key,helper)
}

type idleExit struct{
 Started bool `json:"started"`
 StopRequested bool `json:"stop_requested"`
 Exited bool `json:"exited"`
 ExitZero bool `json:"exit_zero"`
}

func idleExitVerified(raw []byte)bool{
 var e idleExit
 return json.Unmarshal(raw,&e)==nil && e.Started && e.StopRequested && e.Exited && e.ExitZero
}
func validIdleConfig(s string)bool{
 if len(s)==0 || len(s)>65536{return false}
 for _,c:=range []byte(s){if c<33 || c>126{return false}}
 return true
}
func onlineIdle(s restRunnerState,id int,name string)bool{
 return id>0 && s.ID==id && s.Name==name && s.Status=="online" && s.Busy!=nil && !*s.Busy
}
func observeIdleNative(ctx context.Context,helper,config string,id int,name string,read func(context.Context,int)(restRunnerState,error),e *jitEvidence)error{
 if !validIdleConfig(config){return errors.New("invalid JIT frame; retain resources")}
 cmd:=idleCommand(ctx,helper,"-idle-live")
 in,err:=cmd.StdinPipe()
 if err!=nil{return errors.New("native handoff pipe failed")}
 defer in.Close()
 var raw bytes.Buffer
 cmd.Stdout=&raw
 if err:=cmd.Start();err!=nil{return errors.New("native helper start failed; retain resources")}
 done:=make(chan error,1)
 go func(){done<-cmd.Wait()}()
 reaped:=false
 defer func(){
  _=in.Close()
  if !reaped{<-done}
 }()
 // The newline terminates the secret frame, but EOF is the stop request.
 // sudo receives no secret in argv or inherited environment.
 if _,err:=io.WriteString(in,config+"\n");err!=nil{return errors.New("native handoff write failed; retain resources")}
 config=""
 deadline:=time.NewTimer(70*time.Second)
 defer deadline.Stop()
 tick:=time.NewTicker(2*time.Second)
 defer tick.Stop()
 for !e.NativeOnline{
  select{
  case <-ctx.Done():return errors.New("native observation context expired; retain resources")
  case <-deadline.C:return errors.New("native online observation timed out; retain resources")
  case <-done:reaped=true;return errors.New("native helper exited before online; retain resources")
  case <-tick.C:
   s,err:=read(ctx,id)
   if err!=nil || s.ID!=id || s.Name!=name || s.Busy==nil || *s.Busy || (s.Status!="offline" && s.Status!="online"){return errors.New("native runner state unknown or busy; retain resources")}
   e.NativeOnline=onlineIdle(s,id,name)
  }
 }
 if err:=in.Close();err!=nil{return errors.New("native stop request failed; retain resources")}
 // Helper independently bounds listener lifetime and reaps its direct child.
 if err:=<-done;err!=nil{reaped=true;return errors.New("native helper stop not confirmed; retain resources")}
 reaped=true
 if !idleExitVerified(raw.Bytes()){return errors.New("native exit evidence invalid; retain resources")}
 e.NativeExited=true
 // Allow GitHub a short period to observe offline, but never delete on
 // absence, mismatched identity, busy, or an unknown state.
 for i:=0;i<10;i++{
  s,err:=read(ctx,id)
  if err!=nil || s.ID!=id || s.Name!=name || s.Busy==nil || *s.Busy{return errors.New("native post-stop state unknown or busy; retain resources")}
  if offlineRunner(s,id,name){return nil}
  if s.Status!="online"{return errors.New("native post-stop status unknown")}
  select{case <-ctx.Done():return errors.New("native offline observation expired");case <-time.After(2*time.Second):}
 }
 return errors.New("native offline state not confirmed; retain resources")
}
