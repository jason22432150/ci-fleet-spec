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
 cmd:=syntheticCommand(exe,"-supervise-probe",dir)
 cmd.SysProcAttr=&syscall.SysProcAttr{Setsid:true}
 if err:=cmd.Start();err!=nil{return errors.New("supervisor start unknown; retain probe")}
 if err:=cmd.Process.Release();err!=nil{return errors.New("supervisor detach unknown; retain probe")}
 return nil
}
func supervisor(exe,dir string)error{
 if !privateDir(dir) || filepath.Base(dir)!=probeDir{return errors.New("invalid probe directory")}
 // Verify the supervisor is the leader of its own process group (Setsid
 // was requested at launch). This is not a descendant-containment proof.
 if syscall.Getpgrp()!=os.Getpid(){return errors.New("independent process group required")}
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
func run()error{
 if len(os.Args)!=3{return errors.New("select one fixed synthetic probe mode and private directory")}
 exe,err:=trustedExecutable();if err!=nil{return err}
 switch os.Args[1]{
 case "-start-probe":return start(exe,os.Args[2])
 case "-supervise-probe":return supervisor(exe,os.Args[2])
 case "-child-probe":return child(os.Args[2])
 default:return errors.New("unsupported probe mode; live JIT is disabled")
 }
}
func main(){
 if err:=run();err!=nil{fmt.Fprintln(os.Stderr,"P00 job supervisor:",err);os.Exit(1)}
}
