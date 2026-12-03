//go:build darwin

package main

import (
 "crypto/sha256"
 "encoding/hex"
 "os"
 "os/user"
 "path/filepath"
 "reflect"
 "strings"
 "testing"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

func TestIsolatedRunnerCommand(t *testing.T){
 b:=poc.NativeJobBinding{RepositoryID:1478892166,SetID:7,RunID:99,RequestID:42,RunnerID:5,Label:"ci-fleet-p00-job-0123456789abcdef01234567",Commit:strings.Repeat("a",40),Stage:"p00-job-stage.Abc12345",ListenerSHA:strings.Repeat("b",64)}
 for _,name:=range []string{"valid","wrong account","wrong home","root UID","root GID","admin GID","overflow UID","wrong stage","legacy stage","wrong binding","synthetic marker","invalid frame","opaque config","extra path","work path","update enabled"}{t.Run(name,func(t *testing.T){
  binding:=b
  u:=&user.User{Username:"cifleet",HomeDir:poc.NativeRunnerHome,Uid:"502",Gid:"20"}
  root:=filepath.Join(poc.NativeSupervisorRuntimeRoot,b.Stage)
  config:=syntheticNativeJIT("valid")
  switch name{
  case "wrong account":u.Username="other"
  case "wrong home":u.HomeDir="/tmp"
  case "root UID":u.Uid="0"
  case "root GID":u.Gid="0"
  case "admin GID":u.Gid="80"
  case "overflow UID":u.Uid="4294967295"
  case "wrong stage":root="/tmp/"+b.Stage
  case "legacy stage":root=filepath.Join(poc.NativeRunnerHome,b.Stage)
  case "wrong binding":binding.RepositoryID++
  case "synthetic marker":config=poc.NativeProbeValue
  case "invalid frame":config="bad\nframe"
  case "opaque config":config="c3ludGhldGljLWZpeHR1cmU="
  case "extra path","work path","update enabled":config=syntheticNativeJIT(name)
  }
  i,err:=parseIsolatedRunner(u)
  if err!=nil{if name=="valid"{t.Fatal("identity")};return}
  cmd,err:=isolatedRunnerCommand(root,config,binding,i)
  if name!="valid"{if err==nil{t.Fatal("invalid command accepted")};return}
  path:=filepath.Join(root,nativeDir,"bin","Runner.Listener")
  if err!=nil || cmd.Path!=path || !reflect.DeepEqual(cmd.Args,[]string{path,"run"}) ||
   cmd.Dir!=filepath.Join(root,nativeDir) || !reflect.DeepEqual(cmd.Env,poc.NativeRunnerEnv(config)) ||
   cmd.SysProcAttr==nil || cmd.SysProcAttr.Credential==nil ||
   cmd.SysProcAttr.Credential.Uid!=502 || cmd.SysProcAttr.Credential.Gid!=20 ||
   !reflect.DeepEqual(cmd.SysProcAttr.Credential.Groups,[]uint32{20}) ||
   cmd.SysProcAttr.Credential.NoSetGroups || cmd.Cancel!=nil || cmd.Stdin!=nil ||
   cmd.Stdout!=nil || cmd.Stderr!=nil || len(cmd.ExtraFiles)!=0{t.Fatal("unsafe isolated command")}
 })}
}
func TestIsolatedListenerVerification(t *testing.T){
 for _,name:=range []string{"valid","wrong digest","wrong UID","symlink","hardlink","wrong mode","writable bin"}{t.Run(name,func(t *testing.T){
  root:=tempPrivate(t);dir:=filepath.Join(root,nativeDir);bin:=filepath.Join(dir,"bin")
  if os.Mkdir(dir,0700)!=nil || os.Mkdir(bin,0700)!=nil{t.Fatal("fixture")}
  path:=filepath.Join(bin,"Runner.Listener");data:=[]byte("nonexecuted test fixture")
  sum:=sha256.Sum256(data);digest:=hex.EncodeToString(sum[:]);uid:=uint32(os.Geteuid())
  if os.WriteFile(path,data,0700)!=nil{t.Fatal("fixture")}
  switch name{
  case "wrong digest":digest=strings.Repeat("b",64)
  case "wrong UID":uid++
  case "symlink":if os.Rename(path,path+".old")!=nil || os.Symlink(path+".old",path)!=nil{t.Fatal("fixture")}
  case "hardlink":if os.Link(path,path+".link")!=nil{t.Fatal("fixture")}
  case "wrong mode":if os.Chmod(path,0755)!=nil{t.Fatal("fixture")}
  case "writable bin":if os.Chmod(bin,0777)!=nil{t.Fatal("fixture")}
  }
  if (verifyIsolatedListener(root,digest,uid)==nil)!=(name=="valid"){t.Fatal("incorrect Listener verification")}
 })}
}
func TestNativeIsolationHostGate(t *testing.T){
 dir:=tempPrivate(t)
 if isolatedSupervisorHost("/tmp/not-installed") || trustedIsolationExecutable("/tmp/not-installed"){t.Fatal("untrusted executable")}
 if _,err:=verifyNativeIsolation("/tmp/not-installed",dir);err==nil{t.Fatal("untrusted probe root")}
 if _,err:=nativeIsolationChild("/tmp/not-installed",dir);err==nil{t.Fatal("untrusted child")}
 if runIsolatedPreparedNativeJob("/tmp/not-installed",dir,"test",poc.NativeJobBinding{},nil)==nil{t.Fatal("untrusted launch")}
}
