//go:build darwin

package poc

import (
 "context"
 "os/exec"
 "testing"
 "time"
)

func TestNativeVersionAttemptSyntheticProcess(t *testing.T){
 for _,tc:=range []struct{name,script,failure string;code int;expected bool}{
  {"exact","printf '%s\\n' \"$1\"","",0,true},
  {"mismatch","printf '%s\\n' wrong","stdout_mismatch",0,false},
  {"nonzero","printf '%s\\n' synthetic >&2; exit 1","exit_nonzero",1,false},
 }{t.Run(tc.name,func(t *testing.T){
  ctx,stop:=context.WithTimeout(context.Background(),5*time.Second);defer stop()
  cmd:=exec.CommandContext(ctx,"/bin/sh","-c",tc.script,"fixture",RunnerVersion)
  cmd.Dir="/";cmd.Env=[]string{"PATH=/usr/bin:/bin","LC_ALL=C"}
  cmd.WaitDelay=2*time.Second
  got:=observeNativeVersionAttempt(ctx,cmd)
  if !got.Started||got.Exit==nil||got.Exit.Code!=tc.code||got.ExpectedStdout!=tc.expected||
   got.Failure!=tc.failure||got.OutputLimitExceeded{t.Fatal("unexpected synthetic process observation")}
  if tc.code!=0&&got.StderrBytes==0{t.Fatal("missing stderr count")}
 })}
}
