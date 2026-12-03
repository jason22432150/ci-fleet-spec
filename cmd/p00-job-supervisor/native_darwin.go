//go:build darwin

package main

import (
 "context"
 "strings"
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
 "syscall"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

const nativeDir="job-runner"
var nativeStageName=regexp.MustCompile(`^p00-job-stage\.[A-Za-z0-9]{8}$`)
type nativePreparation struct{
 Version string `json:"version"`
 Arch string `json:"arch"`
 ArchiveVerified bool `json:"archive_verified"`
 ListenerSHA string `json:"listener_sha256"`
}
func nativeStage(exe,root string)bool{
 u,err:=user.Current()
 return err==nil && runtime.GOARCH=="amd64" && u.Username=="cifleet" && u.HomeDir=="/Users/cifleet" &&
  os.Getuid()!=0 && os.Getuid()==os.Geteuid() && privateDir(root) &&
  filepath.Dir(root)=="/Users/cifleet" && nativeStageName.MatchString(filepath.Base(root)) &&
  exe==filepath.Join(root,"p00-job-supervisor")
}
func ownedRegular(path string,mode os.FileMode)(os.FileInfo,error){
 deny:=errors.New("native file metadata invalid")
 info,err:=os.Lstat(path)
 if err!=nil || !info.Mode().IsRegular() || info.Mode().Perm()!=mode{return nil,deny}
 st,ok:=info.Sys().(*syscall.Stat_t)
 if !ok || int(st.Uid)!=os.Geteuid(){return nil,deny}
 canonical,err:=filepath.EvalSymlinks(path)
 if err!=nil || canonical!=path{return nil,deny}
 return info,nil
}
func listenerDigest(dir string)(string,error){
 deny:=errors.New("native listener identity unverified")
 if !privateDir(dir){return "",deny}
 path:=filepath.Join(dir,"bin","Runner.Listener")
 info,err:=ownedRegular(path,0700)
 if err!=nil{return "",deny}
 f,err:=os.Open(path);if err!=nil{return "",deny}
 defer f.Close()
 before,err:=f.Stat()
 if err!=nil || !os.SameFile(info,before){return "",deny}
 h:=sha256.New()
 const max=64<<20
 n,err:=io.Copy(h,io.LimitReader(f,max+1))
 if err!=nil || n<=0 || n>max || n!=before.Size(){return "",deny}
 after,err:=f.Stat()
 current,statErr:=os.Lstat(path)
 if err!=nil || statErr!=nil || !os.SameFile(before,current) || after.Size()!=before.Size() ||
  !after.ModTime().Equal(before.ModTime()){return "",deny}
 return hex.EncodeToString(h.Sum(nil)),nil
}
func nativeCleanEnv()[]string{
 return []string{"HOME=/Users/cifleet","USER=cifleet","LOGNAME=cifleet","PATH=/usr/bin:/bin:/usr/sbin:/sbin"}
}

// Credential-free preparation is the only newly exposed native CLI mode.
// A pinned archive must already be staged by the operator. Never reuse an
// idle-runner tree or a partially prepared directory.
func prepareNative(exe,root string)error{
 deny:=errors.New("native preparation failed; retain stage")
 if !nativeStage(exe,root){return errors.New("fresh private cifleet x64 job stage required")}
 if _,err:=ownedRegular(exe,0700);err!=nil{return deny}
 archive:=filepath.Join(root,"archive.tar.gz")
 if _,err:=ownedRegular(archive,0600);err!=nil{return deny}
 if poc.VerifyPinnedRunnerArchive(archive,"darwin","amd64")!=nil{return deny}
 dir:=filepath.Join(root,nativeDir)
 syscall.Umask(0077)
 if os.Mkdir(dir,0700)!=nil || syncDir(root)!=nil{return deny}
 ctx,cancel:=context.WithTimeout(context.Background(),40*time.Second);defer cancel()
 cmd:=exec.CommandContext(ctx,"/usr/bin/tar","-xzf",archive,"-C",dir)
 cmd.Dir=dir;cmd.Env=nativeCleanEnv();cmd.Stdout=io.Discard;cmd.Stderr=io.Discard
 if cmd.Run()!=nil{return deny}
 // The official archive may have a wider executable mode. Normalize only
 // this known file after verifying its canonical owned regular identity.
 binary:=filepath.Join(dir,"bin","Runner.Listener")
 info,err:=os.Lstat(binary)
 canonical,canonicalErr:=filepath.EvalSymlinks(binary)
 if err!=nil || canonicalErr!=nil || canonical!=binary || !info.Mode().IsRegular(){return deny}
 st,ok:=info.Sys().(*syscall.Stat_t)
 if !ok || int(st.Uid)!=os.Geteuid() || info.Mode().Perm()&0100==0 || os.Chmod(binary,0700)!=nil{return deny}
 digest,err:=listenerDigest(dir)
 if err!=nil{return deny}
 cmd=exec.CommandContext(ctx,binary,"--version")
 cmd.Dir=dir;cmd.Env=nativeCleanEnv();cmd.Stderr=io.Discard
 out,err:=cmd.Output()
 if err!=nil || string(out)!=poc.RunnerVersion+"\n"{return deny}
 e:=nativePreparation{Version:poc.RunnerVersion,Arch:"amd64",ArchiveVerified:true,ListenerSHA:digest}
 if persist(root,"native-prepared.json",e)!=nil{return deny}
 return json.NewEncoder(os.Stdout).Encode(map[string]bool{"prepared":true,"archive_verified":true,"live_jit":false})
}

// Build the exact official listener command. There is no command-context,
// STOP frame, timeout or management environment. The JIT secret is provided
// only in the child's environment, as required by the official Runner.
func nativeRunnerCommand(dir,config string)(*exec.Cmd,error){
 if config==poc.NativeProbeValue || len(config)==0 || len(config)>maxDetachedFrame{return nil,errors.New("native JIT input invalid")}
 if _,err:=readDetachedFrame(strings.NewReader(config+"\n"));err!=nil || poc.ValidateNativeJITLayout(config)!=nil{return nil,errors.New("native JIT input invalid")}
 if _,err:=listenerDigest(dir);err!=nil{return nil,err}
 cmd:=exec.Command(filepath.Join(dir,"bin","Runner.Listener"),"run")
 cmd.Dir=dir;cmd.Env=poc.NativeRunnerEnv(config)
 return cmd,nil
}

// Internal-only launch adapter, NOT yet wired to the CLI. The future
// authenticated controller must prove acquisition and exact JIT ownership,
// and persist its own launch intent before authorizing this supervisor.
// It only reports a direct child's natural exit; no remote cleanup.
func runPreparedNativeJob(exe,root,config string,binding poc.NativeJobBinding,report *os.File)error{
 deny:=errors.New("native job launch or exit unverified; retain resources")
 if !nativeStage(exe,root) || syscall.Getpgrp()!=os.Getpid() || !binding.Valid() || binding.Stage!=filepath.Base(root) || report==nil ||
  poc.ValidateNativeJITLayout(config)!=nil{return deny}
 info,err:=report.Stat()
 if err!=nil || info.Mode()&os.ModeNamedPipe==0 || report.Fd()<3{return deny}
 // Never inherit the reporting descriptor in the official Listener.
 syscall.CloseOnExec(int(report.Fd()))
 defer report.Close()
 var prepared nativePreparation
 if readProbeEvidence(root,"native-prepared.json",&prepared)!=nil ||
  prepared.Version!=poc.RunnerVersion || prepared.Arch!="amd64" || !prepared.ArchiveVerified{return deny}
 dir:=filepath.Join(root,nativeDir)
 digest,err:=listenerDigest(dir)
 if err!=nil || digest!=prepared.ListenerSHA || digest!=binding.ListenerSHA{return deny}
 // An existing intent is never reused even after start/exit failure.
 intent:=poc.NativeJobIntent{Protocol:poc.NativeBoundJobProtocol,Binding:binding,SupervisorPID:os.Getpid(),SupervisorPGID:syscall.Getpgrp()}
 if !intent.Valid() || persist(root,"native-launch-intent.json",intent)!=nil{return deny}
 cmd,err:=nativeRunnerCommand(dir,config)
 if err!=nil{return deny}
 config=""
 return runBoundNativeChildReported(root,intent,cmd,report)
}

// Only the fixed native command reaches this internal helper outside tests.
// Persist the direct child PID immediately after Start, then always wait
// naturally even if evidence persistence fails. Never kill or retry.
func runBoundNativeChild(root string,intent poc.NativeJobIntent,cmd *exec.Cmd)error{
 return runBoundNativeChildReported(root,intent,cmd,nil)
}
func runBoundNativeChildReported(root string,intent poc.NativeJobIntent,cmd *exec.Cmd,report io.Writer)error{
 deny:=errors.New("native job process evidence unavailable; retain stage")
 if !intent.Valid() || cmd==nil || cmd.Cancel!=nil || cmd.Process!=nil || cmd.ProcessState!=nil || len(cmd.ExtraFiles)!=0{return deny}
 if err:=cmd.Start();err!=nil{return deny}
 cmd.Env=nil
 started:=poc.NativeJobStarted{Intent:intent,ChildPID:cmd.Process.Pid}
 startOK:=poc.MatchesNativeJobStart(intent.Binding,intent.SupervisorPID,intent,started) &&
  persist(root,"native-started.json",started)==nil
 // Report directly to the controller, not by reading runner-owned files.
 // Local evidence is still required; any report failure never kills the child.
 reportOK:=report==nil || (startOK && poc.WriteNativeJobStart(report,started)==nil)
 evidence,waitErr:=poc.WaitJobProcess(cmd)
 exit:=poc.NativeJobExited{Start:started,Process:evidence}
 exitErr:=persist(root,"native-result.json",exit)
 // Separate local diagnostic sidecar; the existing two-frame protocol stays
 // unchanged. Never restart on update/retry/config-refresh return codes.
 // Keep the original bound start identity with the direct-child observation.
 dispositionErr:=persist(root,"native-exit-disposition.json",struct{
  Start poc.NativeJobStarted `json:"start"`
  Observation poc.NativeRunnerExitObservation `json:"observation"`
 }{started,poc.ObserveNativeRunnerExit(cmd.ProcessState)})
 if !startOK || exitErr!=nil || dispositionErr!=nil || !reportOK || !poc.MatchesNativeJobExit(intent.Binding,intent.SupervisorPID,intent,started,exit){return deny}
 if report!=nil && poc.WriteNativeJobExit(report,exit)!=nil{return deny}
 return waitErr
}
