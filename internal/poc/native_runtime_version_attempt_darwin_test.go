//go:build darwin

package poc

import (
 "encoding/json"
 "strings"
 "testing"
)

func TestNativeVersionFailureClassification(t *testing.T){
 ok:=NativeRunnerExitObservation{Code:0,Reason:"success"}
 failed:=NativeRunnerExitObservation{Code:1,Reason:"terminated_error"}
 signal:=NativeRunnerExitObservation{Code:-1,Reason:"exit_unverified"}
 for _,tc:=range []struct{name string;v NativeVersionAttemptObservation;contextFailed,waitFailed bool;want string}{
  {"start",NativeVersionAttemptObservation{},false,true,"start_failed"},
  {"deadline",NativeVersionAttemptObservation{},true,true,"context_done"},
  {"overflow",NativeVersionAttemptObservation{Started:true,OutputLimitExceeded:true,Exit:&ok},false,true,"output_limit"},
  {"missing wait state",NativeVersionAttemptObservation{Started:true},false,true,"exit_unverified"},
  {"signaled",NativeVersionAttemptObservation{Started:true,Exit:&signal},false,true,"exit_unverified"},
  {"nonzero",NativeVersionAttemptObservation{Started:true,Exit:&failed,ExpectedStdout:true},false,true,"exit_nonzero"},
  {"wait failed",NativeVersionAttemptObservation{Started:true,Exit:&ok,ExpectedStdout:true},false,true,"wait_failed"},
  {"wrong output",NativeVersionAttemptObservation{Started:true,Exit:&ok},false,false,"stdout_mismatch"},
  {"exact success",NativeVersionAttemptObservation{Started:true,Exit:&ok,ExpectedStdout:true},false,false,""},
 }{t.Run(tc.name,func(t *testing.T){
  if nativeVersionFailure(tc.v,tc.contextFailed,tc.waitFailed)!=tc.want{t.Fatal("version classification mismatch")}
 })}
}

func TestNativeVersionOutputBounded(t *testing.T){
 for _,keep:=range []bool{false,true}{
  b:=nativeVersionOutput{keep:keep}
  raw:=strings.Repeat("x",nativeRuntimeACLMax)
  if n,err:=b.Write([]byte(raw));err!=nil || n!=len(raw)||b.count!=len(raw)||b.exceeded{t.Fatal("bounded write failed")}
  if keep!=(b.data.Len()==len(raw)){t.Fatal("unexpected retained bytes")}
  if n,err:=b.Write([]byte("x"));err==nil||n!=0||!b.exceeded||b.count!=len(raw){t.Fatal("oversized write accepted")}
 }
 v:=NativeVersionAttemptObservation{Started:true,StdoutBytes:10,StderrBytes:99,Failure:"stdout_mismatch"}
 data,err:=json.Marshal(v)
 if err!=nil||strings.Contains(string(data),"stdout_mismatch")==false||strings.Contains(string(data),"raw_output"){t.Fatal("unexpected diagnostic schema")}
}
