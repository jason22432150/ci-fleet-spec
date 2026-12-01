//go:build darwin

package main

import (
 "os"
 "path/filepath"
 "reflect"
 "strings"
 "testing"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

func TestNativeJobCommandContract(t *testing.T){
 dir:=tempPrivate(t)
 bin:=filepath.Join(dir,"bin")
 if err:=os.Mkdir(bin,0700);err!=nil{t.Fatal(err)}
 binary:=filepath.Join(bin,"Runner.Listener")
 // Not an executable fixture: only construct the command, never start it.
 if err:=os.WriteFile(binary,[]byte("fixture"),0700);err!=nil{t.Fatal(err)}
 secret:="c3ludGhldGljLWZpeHR1cmU="
 cmd,err:=nativeRunnerCommand(dir,secret)
 if err!=nil{t.Fatal(err)}
 if cmd.Path!=binary || !reflect.DeepEqual(cmd.Args,[]string{binary,"run"}) || cmd.Dir!=dir ||
  cmd.Cancel!=nil || cmd.Stdin!=nil || cmd.Stdout!=nil || cmd.Stderr!=nil ||
  !reflect.DeepEqual(cmd.Env,poc.NativeRunnerEnv(secret)) || strings.Contains(strings.Join(cmd.Args," "),secret){t.Fatal("unsafe native command")}
 for _,input:=range []string{"",poc.NativeProbeValue,"bad\nframe",strings.Repeat("A",maxDetachedFrame+1)}{
  if _,err:=nativeRunnerCommand(dir,input);err==nil{t.Fatal("invalid input accepted")}
 }
 if err:=os.Chmod(binary,0755);err!=nil{t.Fatal(err)}
 if _,err:=nativeRunnerCommand(dir,secret);err==nil{t.Fatal("unexpected file mode accepted")}
 // The hosted temp fixture cannot meet the actual cifleet stage gate.
 if nativeStage(binary,dir) || prepareNative(binary,dir)==nil || runPreparedNativeJob(binary,dir,secret)==nil{t.Fatal("unstaged native execution accepted")}
}
