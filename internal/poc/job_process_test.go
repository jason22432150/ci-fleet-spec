package poc

import(
 "context"
 "io"
 "os"
 "os/exec"
 "testing"
)

func TestJobProcessChild(t *testing.T){
 switch os.Getenv("P00_JOB_PROCESS_TEST"){
 case "success":os.Exit(0)
 case "failure":os.Exit(7)
 }
}
func TestWaitJobProcess(t *testing.T){
 for _,mode:=range []string{"success","failure"}{t.Run(mode,func(t *testing.T){
  cmd:=exec.Command(os.Args[0],"-test.run=^TestJobProcessChild$")
  cmd.Env=append(os.Environ(),"P00_JOB_PROCESS_TEST="+mode)
  cmd.Stdout=io.Discard;cmd.Stderr=io.Discard
  if err:=cmd.Start();err!=nil{t.Fatal(err)}
  e,err:=WaitJobProcess(cmd)
  want:=mode=="success"
  if !e.Started || !e.Exited || e.ExitZero!=want || (err==nil)!=want{t.Fatal("unexpected exit evidence")}
  if _,err:=WaitJobProcess(cmd);err==nil{t.Fatal("double wait permitted")}
 })}
 if _,err:=WaitJobProcess(nil);err==nil{t.Fatal("nil accepted")}
 cmd:=exec.CommandContext(context.Background(),os.Args[0],"-test.run=^TestJobProcessChild$")
 cmd.Env=append(os.Environ(),"P00_JOB_PROCESS_TEST=success")
 cmd.Stdout=io.Discard;cmd.Stderr=io.Discard
 if err:=cmd.Start();err!=nil{t.Fatal(err)}
 if _,err:=WaitJobProcess(cmd);err==nil{t.Error("context-kill command accepted")}
 _=cmd.Wait()
}
