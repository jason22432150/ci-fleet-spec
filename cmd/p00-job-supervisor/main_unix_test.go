//go:build darwin || linux

package main

import (
 "encoding/json"
 "os"
 "os/exec"
 "path/filepath"
 "testing"
 "time"
)

func tempPrivate(t *testing.T)string{
 t.Helper()
 p,err:=filepath.EvalSymlinks(t.TempDir());if err!=nil{t.Fatal(err)}
 if err=os.Chmod(p,0700);err!=nil{t.Fatal(err)}
 return p
}
func waitProbeFile(t *testing.T,path string)[]byte{
 t.Helper()
 deadline:=time.Now().Add(10*time.Second)
 for time.Now().Before(deadline){
  info,err:=os.Lstat(path)
  if err==nil && info.Mode().IsRegular() && info.Mode().Perm()==0600{
   b,err:=os.ReadFile(path)
   if err==nil && json.Valid(b){return b}
  }else if err!=nil && !os.IsNotExist(err){t.Fatal("probe evidence unavailable")}
  time.Sleep(25*time.Millisecond)
 }
 t.Fatal("probe evidence deadline")
 return nil
}
func TestDetachedSyntheticSupervisor(t *testing.T){
 // Build and execute the actual CLI, not an in-process fake manager.
 exe:=filepath.Join(tempPrivate(t),"p00-job-supervisor")
 build:=exec.Command("go","build","-o",exe,".")
 if out,err:=build.CombinedOutput();err!=nil{t.Fatalf("build: %v %s",err,out)}
 for _,tc:=range []struct{name,release string;want bool}{
  {"manager exited before child release",releaseFrame,true},
  {"invalid release", "P00_INVALID_RELEASE_V1\n",false},
 }{t.Run(tc.name,func(t *testing.T){
  root:=tempPrivate(t)
  dir:=filepath.Join(root,probeDir)
  manager:=exec.Command(exe,"-start-probe",root)
  // Run returns only after manager has exited. Its stdin is already EOF.
  if out,err:=manager.CombinedOutput();err!=nil{t.Fatalf("start: %v %s",err,out)}
  waitProbeFile(t,filepath.Join(dir,"launch-intent.json"))
  waitProbeFile(t,filepath.Join(dir,"supervisor-started.json"))
  waitProbeFile(t,filepath.Join(dir,"child-ready.json"))
  if _,err:=os.Stat(filepath.Join(dir,"result.json"));!os.IsNotExist(err){t.Fatal("child exited before release")}
  if err:=exec.Command(exe,"-start-probe",root).Run();err==nil{t.Fatal("duplicate launch allowed")}
  if err:=publishRelease(dir,tc.release);err!=nil{t.Fatal(err)}
  if err:=publishRelease(dir,tc.release);err==nil{t.Fatal("release replay accepted")}
  raw:=waitProbeFile(t,filepath.Join(dir,"result.json"))
  var e result
  if json.Unmarshal(raw,&e)!=nil || e.Protocol!="synthetic-job-v1" || e.LiveJIT || !e.IsolatedSession ||
   !e.Process.Started || !e.Process.Exited || e.Process.ExitZero!=tc.want{t.Fatalf("wrong synthetic outcome: %+v",e)}
 })}
 t.Run("one command verification",func(t *testing.T){
  root:=tempPrivate(t)
  raw,err:=exec.Command(exe,"-verify-probe",root).Output()
  if err!=nil{t.Fatal(err)}
  var v verifiedProbe
  if json.Unmarshal(raw,&v)!=nil || !v.ManagerExited || !v.ChildReadyAfterManagerExit ||
   !v.DuplicateLaunchDenied || v.LiveJIT || v.Result.LiveJIT || !v.Result.IsolatedSession ||
   !v.Result.Process.Started || !v.Result.Process.Exited || !v.Result.Process.ExitZero{t.Fatal("unexpected verification")}
  if err:=exec.Command(exe,"-verify-probe",root).Run();err==nil{t.Fatal("verification replay")}
 })
 root:=tempPrivate(t)
 if err:=os.Chmod(root,0755);err!=nil{t.Fatal(err)}
 if err:=exec.Command(exe,"-start-probe",root).Run();err==nil{t.Fatal("nonprivate root accepted")}
 if _,err:=os.Stat(filepath.Join(root,probeDir));!os.IsNotExist(err){t.Fatal("invalid root mutated")}
 for _,mode:=range []string{"-live-jit","-supervise-native","-prepare-native"}{
  if err:=exec.Command(exe,mode,root).Run();err==nil{t.Fatal("unapproved native mode accepted")}
 }
}
