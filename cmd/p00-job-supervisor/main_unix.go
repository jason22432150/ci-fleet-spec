//go:build darwin || linux

// P00 synthetic supervisor: no live JIT, no shell, no arbitrary command.
package main

import (
 "bytes"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "os/exec"
 "path/filepath"
 "syscall"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

const probeDir = "p00-job-supervisor-probe"
const releaseFrame = "P00_SYNTHETIC_RELEASE_V1\n"

func privateDir(dir string)bool{
 if !filepath.IsAbs(dir) || filepath.Clean(dir)!=dir{return false}
 canonical,err:=filepath.EvalSymlinks(dir)
 if err!=nil || canonical!=dir{return false}
 info,err:=os.Lstat(dir)
 if err!=nil || !info.IsDir() || info.Mode().Perm()!=0700{return false}
 st,ok:=info.Sys().(*syscall.Stat_t)
 return ok && int(st.Uid)==os.Geteuid()
}
func syncDir(dir string)error{
 f,err:=os.Open(dir);if err!=nil{return err}
 defer f.Close()
 return f.Sync()
}
func persist(dir,name string,v any)error{
 if !privateDir(dir){return errors.New("private probe directory required")}
 b,err:=json.Marshal(v);if err!=nil || len(b)>1024{return errors.New("probe evidence invalid")}
 f,err:=os.OpenFile(filepath.Join(dir,name),os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)
 if err!=nil{return errors.New("probe evidence already exists or unavailable")}
 b=append(b,'\n')
 n,err:=f.Write(b)
 if err==nil && n!=len(b){err=io.ErrShortWrite}
 if err==nil{err=f.Sync()}
 closeErr:=f.Close()
 if err!=nil || closeErr!=nil || syncDir(dir)!=nil{return errors.New("probe evidence persistence failed; retain directory")}
 return nil
}
func syntheticCommand(exe,mode,dir string)*exec.Cmd{
 cmd:=exec.Command(exe,mode,dir)
 cmd.Dir=dir
 cmd.Env=[]string{"PATH=/usr/bin:/bin"}
 // No inherited manager pipe, terminal or credential environment.
 // Nil standard streams are connected by os/exec to the null device.
 return cmd
}
func trustedExecutable()(string,error){
 exe,err:=os.Executable()
 if err!=nil{return "",errors.New("probe executable unavailable")}
 canonical,err:=filepath.EvalSymlinks(exe)
 if err!=nil || canonical!=exe{return "",errors.New("probe executable must be canonical")}
 info,err:=os.Lstat(exe)
 if err!=nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022!=0{return "",errors.New("probe executable metadata invalid")}
 st,ok:=info.Sys().(*syscall.Stat_t)
 if !ok || int(st.Uid)!=os.Geteuid(){return "",errors.New("probe executable owner mismatch")}
 return exe,nil
}
type result struct {
 Protocol string `json:"protocol"`
 LiveJIT bool `json:"live_jit"`
 IsolatedSession bool `json:"isolated_session"`
 Process poc.JobProcessEvidence `json:"process"`
}
// Start creates a one-shot durable directory before launching. The manager
// owns no pipe or Wait/kill hook. Any start/release error is ambiguous and
// retains the directory; another invocation cannot reuse it.
func start(exe,root string)error{
 if !privateDir(root){return errors.New("private canonical probe root required")}
 dir:=filepath.Join(root,probeDir)
 if err:=os.Mkdir(dir,0700);err!=nil{return errors.New("fresh probe reservation required")}
 if syncDir(root)!=nil || persist(dir,"launch-intent.json",map[string]bool{"synthetic":true,"live_jit":false})!=nil{return errors.New("probe launch intent not persisted")}
 return detachWithFrame(exe,"-supervise-probe",dir,poc.NativeProbeValue)
}
func supervisor(exe,dir string)error{
 if !privateDir(dir) || filepath.Base(dir)!=probeDir{return errors.New("invalid probe directory")}
 // Verify the supervisor is the leader of its own process group (Setsid
 // was requested at launch). This is not a descendant-containment proof.
 if syscall.Getpgrp()!=os.Getpid(){return errors.New("independent process group required")}
 value,err:=readDetachedFrame(os.Stdin)
 _=os.Stdin.Close()
 if err!=nil || value!=poc.NativeProbeValue{return errors.New("synthetic supervisor frame required")}
 if err:=persist(dir,"supervisor-started.json",map[string]bool{"isolated_group":true});err!=nil{return err}
 cmd:=syntheticCommand(exe,"-child-probe",dir)
 if err:=cmd.Start();err!=nil{return errors.New("synthetic child start failed")}
 evidence,waitErr:=poc.WaitJobProcess(cmd)
 // Persist natural exit even on failure. Never signal/kill a child on
 // manager EOF, timeout, or status-read error.
 if err:=persist(dir,"result.json",result{Protocol:"synthetic-job-v1",IsolatedSession:true,Process:evidence});err!=nil{return err}
 return waitErr
}
func child(dir string)error{
 if !privateDir(dir) || filepath.Base(dir)!=probeDir{return errors.New("invalid child probe directory")}
 if err:=persist(dir,"child-ready.json",map[string]bool{"ready":true});err!=nil{return err}
 // Only this fixed synthetic fixture has a deadline. Real jobs will not
 // use this release protocol or timeout. No remote resource is involved.
 until:=time.Now().Add(15*time.Second)
 for time.Now().Before(until){
  path:=filepath.Join(dir,"release")
  info,err:=os.Lstat(path)
  if err==nil{
   if !info.Mode().IsRegular() || info.Mode().Perm()!=0600 || info.Size()!=int64(len(releaseFrame)){return errors.New("invalid synthetic release")}
   f,err:=os.Open(path);if err!=nil{return errors.New("release unavailable")}
   b,err:=io.ReadAll(io.LimitReader(f,64));_ = f.Close()
   if err!=nil || !bytes.Equal(b,[]byte(releaseFrame)){return errors.New("invalid synthetic release")}
   return nil
  }
  if !os.IsNotExist(err){return errors.New("release observation failed")}
  time.Sleep(25*time.Millisecond)
 }
 return errors.New("synthetic release deadline expired")
}
// Publish only a complete fixture frame. The child must never observe a
// partially written release. Link is atomic and refuses an existing target;
// keep the pending file as evidence, including on failure.
func publishRelease(dir,frame string)error{
 if !privateDir(dir) || filepath.Base(dir)!=probeDir ||
  (frame!=releaseFrame && frame!="P00_INVALID_RELEASE_V1\n"){return errors.New("invalid synthetic release request")}
 pending:=filepath.Join(dir,"release.pending")
 f,err:=os.OpenFile(pending,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)
 if err!=nil{return errors.New("release reservation unavailable")}
 n,err:=io.WriteString(f,frame)
 if err==nil && n!=len(frame){err=io.ErrShortWrite}
 if err==nil{err=f.Sync()}
 closeErr:=f.Close()
 if err!=nil || closeErr!=nil{return errors.New("release write failed")}
 if os.Link(pending,filepath.Join(dir,"release"))!=nil || syncDir(dir)!=nil{return errors.New("release publication failed")}
 return nil
}

// Read only bounded fixed-schema synthetic evidence from the owned private
// directory. A result is not an authorization to remove a Runner.
func readProbeEvidence(dir,name string,v any)error{
 if !privateDir(dir){return errors.New("private evidence directory required")}
 path:=filepath.Join(dir,name)
 deadline:=time.Now().Add(10*time.Second)
 for time.Now().Before(deadline){
  info,err:=os.Lstat(path)
  if err==nil{
   st,ok:=info.Sys().(*syscall.Stat_t)
   if !ok || int(st.Uid)!=os.Geteuid() || !info.Mode().IsRegular() ||
    info.Mode().Perm()!=0600 || info.Size()>1024{return errors.New("invalid evidence metadata")}
   file,err:=os.Open(path)
   if err!=nil{return errors.New("evidence open failed")}
   opened,err:=file.Stat()
   if err!=nil || !os.SameFile(info,opened){_ = file.Close();return errors.New("evidence identity changed")}
   raw,err:=io.ReadAll(io.LimitReader(file,1025))
   _=file.Close()
   if err!=nil || len(raw)>1024{return errors.New("evidence read failed")}
   if json.Valid(raw){
    dec:=json.NewDecoder(bytes.NewReader(raw));dec.DisallowUnknownFields()
    if dec.Decode(v)!=nil{return errors.New("invalid evidence schema")}
    return nil
   }
  }else if !os.IsNotExist(err){return errors.New("evidence unavailable")}
  time.Sleep(25*time.Millisecond)
 }
 return errors.New("synthetic evidence deadline; retain probe")
}

type verifiedProbe struct{
 ManagerExited bool `json:"manager_exited"`
 ChildReadyAfterManagerExit bool `json:"child_ready_after_manager_exit"`
 DuplicateLaunchDenied bool `json:"duplicate_launch_denied"`
 LiveJIT bool `json:"live_jit"`
 Result result `json:"result"`
}

// Local one-command synthetic acceptance. This wrapper is not the manager;
// it waits for the separately spawned manager to exit before releasing the
// child. The supervisor has no dependency on wrapper stdin or cancellation.
// All evidence is from this fresh one-shot directory.
func verifyProbe(exe,root string)(verifiedProbe,error){
 var v verifiedProbe
 if !privateDir(root){return v,errors.New("private canonical probe root required")}
 cmd:=syntheticCommand(exe,"-start-probe",root)
 if cmd.Run()!=nil{return v,errors.New("synthetic manager failed; retain probe")}
 v.ManagerExited=true
 dir:=filepath.Join(root,probeDir)
 var launch,started,ready map[string]bool
 if readProbeEvidence(dir,"launch-intent.json",&launch)!=nil ||
  len(launch)!=2 || !launch["synthetic"] || launch["live_jit"] ||
  readProbeEvidence(dir,"supervisor-started.json",&started)!=nil ||
  len(started)!=1 || !started["isolated_group"] ||
  readProbeEvidence(dir,"child-ready.json",&ready)!=nil ||
  len(ready)!=1 || !ready["ready"]{return v,errors.New("synthetic readiness not confirmed")}
 if _,err:=os.Lstat(filepath.Join(dir,"result.json"));!os.IsNotExist(err){return v,errors.New("child already exited or unknown")}
 v.ChildReadyAfterManagerExit=true
 // An already existing exclusive reservation must refuse a second manager.
 if syntheticCommand(exe,"-start-probe",root).Run()==nil{return v,errors.New("duplicate synthetic launch accepted")}
 v.DuplicateLaunchDenied=true
 if publishRelease(dir,releaseFrame)!=nil{return v,errors.New("synthetic release failed")}
 if readProbeEvidence(dir,"result.json",&v.Result)!=nil ||
  v.Result.Protocol!="synthetic-job-v1" || v.Result.LiveJIT || !v.Result.IsolatedSession ||
  !v.Result.Process.Started || !v.Result.Process.Exited || !v.Result.Process.ExitZero {
  return v,errors.New("synthetic natural exit not confirmed; retain probe")
 }
 return v,nil
}

func run()error{
 if len(os.Args)!=3{return errors.New("select one fixed synthetic probe mode and private directory")}
 if os.Args[1]=="-verify-native-isolation" || os.Args[1]=="-native-isolation-child" || os.Args[1]=="-observe-native-uid" || os.Args[1]=="-inspect-native-runtime"{return runNativeIsolationMode(os.Args[1],os.Args[2])}
 exe,err:=trustedExecutable();if err!=nil{return err}
 switch os.Args[1]{
 case "-prepare-native":return prepareNative(exe,os.Args[2])
 case "-start-probe":return start(exe,os.Args[2])
 case "-verify-probe":
  v,err:=verifyProbe(exe,os.Args[2]);if err!=nil{return err}
  return json.NewEncoder(os.Stdout).Encode(v)
 case "-supervise-probe":return supervisor(exe,os.Args[2])
 case "-child-probe":return child(os.Args[2])
 default:return errors.New("unsupported probe mode; live JIT is disabled")
 }
}
func main(){
 if err:=run();err!=nil{fmt.Fprintln(os.Stderr,"P00 job supervisor:",err);os.Exit(1)}
}
