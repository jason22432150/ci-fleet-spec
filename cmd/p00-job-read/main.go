package main
import(
 "context"
 "encoding/json"
 "flag"
 "fmt"
 "os"
 "time"
 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)
func main(){
 app:=flag.String("app-id","","local App ID")
 key:=flag.String("private-key","","local PEM path")
 sha:=flag.String("reviewed-commit","","immutable sandbox commit SHA")
 allow:=flag.Bool("allow-token-exchange",false,"approve scoped Actions/Contents read token only")
 flag.Parse()
 if !*allow || *app=="" || *key=="" || *sha=="" || flag.NArg()!=0{fmt.Fprintln(os.Stderr,"P00 job read: explicit read exchange and immutable commit required");os.Exit(1)}
 ctx,cancel:=context.WithTimeout(context.Background(),2*time.Minute);defer cancel()
 var e poc.JobReadEvidence
 var probeErr error
 _,err:=poc.WithSandboxJobReadToken(ctx,*app,*key,*allow,func(token string)error{
  e,probeErr=poc.CheckSandboxJobRead(ctx,token,*sha);return probeErr
 })
 if err!=nil{if probeErr!=nil{err=probeErr};fmt.Fprintln(os.Stderr,"P00 job read:",err);os.Exit(1)}
 if json.NewEncoder(os.Stdout).Encode(e)!=nil{os.Exit(1)}
}
