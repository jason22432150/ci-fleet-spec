//go:build darwin

package main

import (
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "io"
 "os"
 "os/exec"
 "os/user"
 "path/filepath"
 "regexp"
 "runtime"
 "strconv"
 "strings"
 "syscall"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

type isolatedRunnerIdentity struct{uid,gid uint32}
func(i isolatedRunnerIdentity)valid()bool{
 return i.uid>0 && i.uid<1<<31 && i.gid>0 && i.gid<1<<31
}
func parseIsolatedRunner(u *user.User)(isolatedRunnerIdentity,error){
 deny:=errors.New("dedicated nonroot Runner identity required")
 if u==nil || u.Username!="cifleet" || u.HomeDir!=poc.NativeRunnerHome{return isolatedRunnerIdentity{},deny}
 uid,e1:=strconv.ParseUint(u.Uid,10,32)
 gid,e2:=strconv.ParseUint(u.Gid,10,32)
 i:=isolatedRunnerIdentity{uint32(uid),uint32(gid)}
 if e1!=nil || e2!=nil || !i.valid() || i.gid==80 ||
  strconv.FormatUint(uid,10)!=u.Uid || strconv.FormatUint(gid,10)!=u.Gid{return isolatedRunnerIdentity{},deny}
 return i,nil
}
func lookupIsolatedRunner()(isolatedRunnerIdentity,error){
 deny:=errors.New("nonadministrative cifleet account required")
 u,err:=user.Lookup("cifleet")
 if err!=nil{return isolatedRunnerIdentity{},deny}
 i,err:=parseIsolatedRunner(u)
 if err!=nil{return isolatedRunnerIdentity{},deny}
 groups,err:=u.GroupIds()
 if err!=nil{return isolatedRunnerIdentity{},deny}
 for _,g:=range groups{if g=="0" || g=="80"{return isolatedRunnerIdentity{},deny}}
 return i,nil
}
func isolatedChildAttr(i isolatedRunnerIdentity)*syscall.SysProcAttr{
 return &syscall.SysProcAttr{Credential:&syscall.Credential{
  Uid:i.uid,Gid:i.gid,Groups:[]uint32{i.gid},NoSetGroups:false,
 }}
}
func isolationOwner(info os.FileInfo,uid uint32)bool{
 if info==nil{return false}
 st,ok:=info.Sys().(*syscall.Stat_t)
 return ok && st.Uid==uid
}
func rootProtectedDirectory(path string,private bool)bool{
 if !filepath.IsAbs(path) || filepath.Clean(path)!=path{return false}
 for d:=path;;d=filepath.Dir(d){
  info,err:=os.Lstat(d)
  if err!=nil || !info.IsDir() || !isolationOwner(info,0) || info.Mode().Perm()&0022!=0{return false}
  if d==path && private && info.Mode()!=os.ModeDir|0700{return false}
  if d=="/"{return true}
 }
}
func trustedIsolationExecutable(exe string)bool{
 if exe!=poc.NativeSupervisorInstallPath || !rootProtectedDirectory(filepath.Dir(exe),false){return false}
 actual,err:=os.Executable()
 if err!=nil || actual!=exe{return false}
 info,err:=os.Lstat(exe)
 if err!=nil || info.Mode()!=0755 || !isolationOwner(info,0){return false}
 st,ok:=info.Sys().(*syscall.Stat_t)
 return ok && st.Nlink==1
}
func isolatedSupervisorHost(exe string)bool{
 return runtime.GOARCH=="amd64" && os.Getuid()==0 && os.Geteuid()==0 &&
  trustedIsolationExecutable(exe) && rootProtectedDirectory(poc.NativeSupervisorEvidenceRoot,true)
}

func isolatedRunnerCommand(root,config string,b poc.NativeJobBinding,i isolatedRunnerIdentity)(*exec.Cmd,error){
 deny:=errors.New("isolated native command denied")
 if !i.valid() || i.gid==80 || !b.Valid() || root!=filepath.Join(poc.NativeRunnerHome,b.Stage) ||
  config==poc.NativeProbeValue || len(config)==0 || len(config)>maxDetachedFrame{return nil,deny}
 if _,err:=readDetachedFrame(strings.NewReader(config+"\n"));err!=nil || poc.ValidateNativeJITLayout(config)!=nil{return nil,deny}
 dir:=filepath.Join(root,nativeDir)
 cmd:=exec.Command(filepath.Join(dir,"bin","Runner.Listener"),"run")
 cmd.Dir=dir
 cmd.Env=poc.NativeRunnerEnv(config)
 cmd.SysProcAttr=isolatedChildAttr(i)
 return cmd,nil
}
func isolatedStageDir(path string,uid uint32,private bool)(os.FileInfo,error){
 deny:=errors.New("runner directory identity not verified")
 canonical,err:=filepath.EvalSymlinks(path)
 if err!=nil || canonical!=path{return nil,deny}
 info,err:=os.Lstat(path)
 if err!=nil || !info.IsDir() || !isolationOwner(info,uid) ||
  info.Mode().Perm()&0022!=0 || info.Mode().Perm()&0500!=0500 ||
  (private && info.Mode()!=os.ModeDir|0700){return nil,deny}
 return info,nil
}
func isolatedListenerFile(info os.FileInfo,uid uint32)bool{
 if info==nil || info.Mode()!=0700 || !isolationOwner(info,uid) || info.Size()<=0 || info.Size()>64<<20{return false}
 st,ok:=info.Sys().(*syscall.Stat_t)
 return ok && st.Nlink==1
}
func sameIsolatedFile(a,b os.FileInfo)bool{
 return a!=nil && b!=nil && os.SameFile(a,b) && a.Mode()==b.Mode() &&
  a.Size()==b.Size() && a.ModTime().Equal(b.ModTime())
}
// Root never executes or writes the runner-owned tree. Read only a bounded
// regular Listener, verify the controller-provided archive-derived digest.
// Ancestor/launch races and whole-package integrity remain separate issues.
func verifyIsolatedListener(root,digest string,uid uint32)error{
 deny:=errors.New("isolated Listener integrity unavailable")
 paths:=[]string{root,filepath.Join(root,nativeDir),filepath.Join(root,nativeDir,"bin")}
 var beforeDirs [3]os.FileInfo
 for k,path:=range paths{
  info,err:=isolatedStageDir(path,uid,k<2)
  if err!=nil{return deny};beforeDirs[k]=info
 }
 path:=filepath.Join(paths[2],"Runner.Listener")
 initial,err:=os.Lstat(path)
 if err!=nil || !isolatedListenerFile(initial,uid){return deny}
 fd,err:=syscall.Open(path,syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0)
 if err!=nil{return deny}
 f:=os.NewFile(uintptr(fd),path);defer f.Close()
 before,err:=f.Stat()
 if err!=nil || !isolatedListenerFile(before,uid) || !sameIsolatedFile(initial,before){return deny}
 hash:=sha256.New()
 n,err:=io.Copy(hash,io.LimitReader(f,(64<<20)+1))
 if err!=nil || n!=before.Size() || hex.EncodeToString(hash.Sum(nil))!=digest{return deny}
 after,err:=f.Stat();current,pathErr:=os.Lstat(path)
 if err!=nil || pathErr!=nil || !isolatedListenerFile(after,uid) || !isolatedListenerFile(current,uid) ||
  !sameIsolatedFile(before,after) || !sameIsolatedFile(before,current){return deny}
 for k,path:=range paths{
  info,err:=isolatedStageDir(path,uid,k<2)
  if err!=nil || !os.SameFile(info,beforeDirs[k]){return deny}
 }
 return nil
}

// Internal production-shaped adapter, intentionally not exposed by run().
// Only the trusted controller can eventually supply an authorized binding,
// JIT frame and owned pipe. Root evidence lives outside the runner stage.
// The child always gets explicit nonroot UID/GID and primary group only.
func runIsolatedPreparedNativeJob(exe,root,config string,b poc.NativeJobBinding,report *os.File)error{
 deny:=errors.New("isolated native launch denied; retain reservation")
 if !isolatedSupervisorHost(exe) || syscall.Getpgrp()!=os.Getpid() || report==nil ||
  !b.Valid() || root!=filepath.Join(poc.NativeRunnerHome,b.Stage){return deny}
 info,err:=report.Stat()
 if err!=nil || info.Mode()&os.ModeNamedPipe==0 || report.Fd()<3{return deny}
 syscall.CloseOnExec(int(report.Fd()));defer report.Close()
 i,err:=lookupIsolatedRunner()
 if err!=nil || verifyIsolatedListener(root,b.ListenerSHA,i.uid)!=nil{return deny}
 cmd,err:=isolatedRunnerCommand(root,config,b,i)
 if err!=nil{return deny}
 // Require a root-owned one-shot approval for the exact binding,
 // actual installed binary and target UID/GID before consuming the stage.
 digest,err:=isolatedSupervisorDigest(exe)
 if err!=nil{return deny}
 evidence,err:=reserveApprovedNativeLaunch(poc.NativeSupervisorEvidenceRoot,b,digest,i,time.Now())
 if err!=nil{return deny}
 intent:=poc.NativeJobIntent{Protocol:poc.NativeBoundJobProtocol,Binding:b,SupervisorPID:os.Getpid(),SupervisorPGID:syscall.Getpgrp()}
 if !intent.Valid() || persist(evidence,"native-launch-intent.json",intent)!=nil{return deny}
 if verifyIsolatedListener(root,b.ListenerSHA,i.uid)!=nil{return deny}
 return runBoundNativeChildReported(evidence,intent,cmd,report)
}

var isolationProbeName=regexp.MustCompile(`^p00-isolation-probe\.[A-Za-z0-9]{1,32}$`)
const isolationSentinel="isolation-sentinel.json"

// Only this credential-free probe is exposed, with a fixed root-owned
// installation/evidence parent. It cannot run Runner or accept JIT.
func verifyNativeIsolation(exe,root string)(poc.NativeIsolationEvidence,error){
 var v poc.NativeIsolationEvidence
 deny:=errors.New("native identity isolation probe failed; retain evidence")
 if root!=poc.NativeSupervisorEvidenceRoot || !isolatedSupervisorHost(exe){return v,deny}
 i,err:=lookupIsolatedRunner()
 if err!=nil{return v,deny}
 dir,err:=os.MkdirTemp(root,"p00-isolation-probe.")
 if err!=nil || !isolationProbeName.MatchString(filepath.Base(dir)) || syncDir(root)!=nil{return v,deny}
 if persist(dir,isolationSentinel,map[string]bool{"synthetic":true})!=nil{return v,deny}
 ctx,cancel:=context.WithTimeout(context.Background(),15*time.Second);defer cancel()
 cmd:=exec.CommandContext(ctx,exe,"-native-isolation-child",dir)
 cmd.Dir="/";cmd.Env=nativeCleanEnv();cmd.SysProcAttr=isolatedChildAttr(i)
 raw,err:=cmd.Output()
 if err!=nil || len(raw)>1024 || json.Unmarshal(raw,&v)!=nil || !v.Valid(){return poc.NativeIsolationEvidence{},deny}
 if persist(dir,"isolation-result.json",v)!=nil{return poc.NativeIsolationEvidence{},deny}
 return v,nil
}
func nativeIsolationChild(exe,dir string)(poc.NativeIsolationEvidence,error){
 var v poc.NativeIsolationEvidence
 deny:=errors.New("native isolation child denied")
 if runtime.GOARCH!="amd64" || !trustedIsolationExecutable(exe) ||
  filepath.Dir(dir)!=poc.NativeSupervisorEvidenceRoot || filepath.Clean(dir)!=dir ||
  !isolationProbeName.MatchString(filepath.Base(dir)){return v,deny}
 i,err:=lookupIsolatedRunner()
 if err!=nil || os.Getuid()!=int(i.uid) || os.Geteuid()!=int(i.uid) ||
  os.Getgid()!=int(i.gid) || os.Getegid()!=int(i.gid){return v,deny}
 v.RunnerIdentity=true
 groups,err:=os.Getgroups()
 if err!=nil{return v,deny}
 // macOS may resolve supplementary groups dynamically. Reject privileged
 // groups even if the kernel reports other nonprivileged account groups.
 v.NoPrivilegedGroups=true
 for _,g:=range groups{if g==0 || g==80{v.NoPrivilegedGroups=false}}
 f,err:=os.Open(filepath.Join(dir,isolationSentinel))
 if f!=nil{_ = f.Close()}
 v.EvidenceReadDenied=os.IsPermission(err)
 // No create, truncate or actual write; test only opening for write.
 f,err=os.OpenFile(filepath.Join(dir,isolationSentinel),os.O_WRONLY,0)
 if f!=nil{_ = f.Close()}
 v.EvidenceWriteDenied=os.IsPermission(err)
 if !v.Valid(){return v,deny}
 return v,nil
}
func runNativeIsolationMode(mode,arg string)error{
 exe,err:=os.Executable()
 if err!=nil{return errors.New("isolation executable unavailable")}
 if mode=="-observe-native-uid"{
  v,err:=observeDedicatedNativeUID(exe,arg)
  if err!=nil{return err}
  return json.NewEncoder(os.Stdout).Encode(v)
 }
 var v poc.NativeIsolationEvidence
 switch mode{
 case "-verify-native-isolation":v,err=verifyNativeIsolation(exe,arg)
 case "-native-isolation-child":v,err=nativeIsolationChild(exe,arg)
 default:return errors.New("unsupported isolation mode")
 }
 if err!=nil{return err}
 return json.NewEncoder(os.Stdout).Encode(v)
}
