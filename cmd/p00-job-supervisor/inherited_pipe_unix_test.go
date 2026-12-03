//go:build darwin || linux

package main

import (
 "bytes"
 "context"
 "encoding/base64"
 "encoding/json"
 "io"
 "os"
 "os/exec"
 "strings"
 "testing"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

// Re-exec the actual test binary with FD0 inherited from os/exec.
// Test-only path, no root, tokens, real JIT or official Runner.
func TestInheritedPipeFixtureChild(t *testing.T){
 name:=os.Getenv("P00_INHERITED_PIPE_FIXTURE")
 if name==""{return}
 deadline:=time.Now().Add(3*time.Second)
 if name=="no EOF" || name=="no bytes" || name=="jit no EOF"{deadline=time.Now().Add(500*time.Millisecond)}
 if name=="expired"{deadline=time.Now().Add(-time.Second)}
 var got string
 var err error
 if strings.HasPrefix(name,"jit "){got,err=readInheritedNativeJIT(os.Stdin,deadline)}else{got,err=readInheritedDetachedFrame(os.Stdin,deadline)}
 want:=""
 switch name{
 case "complete":want=poc.NativeProbeValue
 case "maximum":want=strings.Repeat("A",maxDetachedFrame)
 case "jit complete":want=syntheticNativeJIT("valid")
 }
 if want!=""{
  if err!=nil || got!=want{t.Fatal("complete inherited frame rejected")}
 }else if err==nil || got!=""{t.Fatal("invalid inherited frame accepted")}
}
func TestInheritedDetachedPipe(t *testing.T){
 for _,tc:=range []struct{name,frame string;hold,regular bool}{
  {"complete",poc.NativeProbeValue+"\n",false,false},
  {"maximum",strings.Repeat("A",maxDetachedFrame)+"\n",false,false},
  {"no EOF",poc.NativeProbeValue+"\n",true,false},
  {"no bytes","",true,false},
  {"missing LF",poc.NativeProbeValue,false,false},
  {"extra frame",poc.NativeProbeValue+"\nextra\n",false,false},
  {"oversize",strings.Repeat("A",maxDetachedFrame+1)+"\n",false,false},
  {"empty","",false,false},
  {"expired","",false,false},
  {"regular input",poc.NativeProbeValue+"\n",false,true},
  {"jit complete",syntheticNativeJIT("valid")+"\n",false,false},
  {"jit opaque","c3ludGhldGljLWZpeHR1cmU=\n",false,false},
  {"jit probe marker",poc.NativeProbeValue+"\n",false,false},
  {"jit unexpected path",syntheticNativeJIT("extra path")+"\n",false,false},
  {"jit work path",syntheticNativeJIT("work path")+"\n",false,false},
  {"jit update enabled",syntheticNativeJIT("update enabled")+"\n",false,false},
  {"jit no EOF",syntheticNativeJIT("valid")+"\n",true,false},
  {"jit regular input",syntheticNativeJIT("valid")+"\n",false,true},
 }{t.Run(tc.name,func(t *testing.T){
  ctx,cancel:=context.WithTimeout(context.Background(),6*time.Second);defer cancel()
  cmd:=exec.CommandContext(ctx,os.Args[0],"-test.run=^TestInheritedPipeFixtureChild$")
  cmd.Env=[]string{"P00_INHERITED_PIPE_FIXTURE="+tc.name}
  var out bytes.Buffer
  cmd.Stdout=&out;cmd.Stderr=&out
  var rd,wr *os.File
  if tc.regular{
   var err error
   rd,err=os.CreateTemp(t.TempDir(),"regular")
   if err!=nil{t.Fatal(err)}
   defer rd.Close()
   if _,err=io.WriteString(rd,tc.frame);err!=nil{t.Fatal(err)}
   if _,err=rd.Seek(0,io.SeekStart);err!=nil{t.Fatal(err)}
  }else{
   var err error
   rd,wr,err=os.Pipe();if err!=nil{t.Fatal(err)}
   defer rd.Close();defer wr.Close()
   if wr.SetWriteDeadline(time.Now().Add(4*time.Second))!=nil{t.Fatal("fixture write deadline")}
  }
  cmd.Stdin=rd
  if err:=cmd.Start();err!=nil{t.Fatal(err)}
  _=rd.Close()
  var writeErr error
  if wr!=nil{
   if tc.frame!=""{_,writeErr=io.WriteString(wr,tc.frame)}
   if !tc.hold{_ = wr.Close()}
  }
  err:=cmd.Wait()
  if ctx.Err()!=nil || writeErr!=nil || err!=nil{t.Fatal("inherited pipe fixture failed",ctx.Err(),writeErr,err,out.String())}
 })}
}

// Fixed nonsecret values for policy and command-construction tests only.
func syntheticNativeJIT(mode string)string{
 enc:=base64.StdEncoding.EncodeToString
 work,disableUpdate:="_work",true
 if mode=="work path"{work="../outside"}
 if mode=="update enabled"{disableUpdate=false}
 settings,_:=json.Marshal(struct{
  WorkFolder string
  Ephemeral bool
  DisableUpdate bool
 }{work,true,disableUpdate})
 files:=map[string]string{".runner":enc(settings),".credentials":enc([]byte("synthetic")),".credentials_rsaparams":enc([]byte("synthetic"))}
 if mode=="extra path"{files["bin/Runner.Listener"]=enc([]byte("synthetic"))}
 raw,_:=json.Marshal(files)
 return enc(raw)
}
