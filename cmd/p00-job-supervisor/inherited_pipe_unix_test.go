//go:build darwin || linux

package main

import (
 "bytes"
 "context"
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
 if name=="no EOF" || name=="no bytes"{deadline=time.Now().Add(500*time.Millisecond)}
 if name=="expired"{deadline=time.Now().Add(-time.Second)}
 got,err:=readInheritedDetachedFrame(os.Stdin,deadline)
 want:=""
 switch name{
 case "complete":want=poc.NativeProbeValue
 case "maximum":want=strings.Repeat("A",maxDetachedFrame)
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
