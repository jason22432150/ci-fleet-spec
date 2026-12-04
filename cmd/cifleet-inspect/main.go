// cifleet-inspect is an offline diagnostic CLI, not the Controller service.
package main

import (
 "encoding/json"
 "flag"
 "fmt"
 "io"
 "os"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/management"
)

const maxInputBytes=32<<20

func run(args []string,in io.Reader,out,errOut io.Writer,clock func()time.Time)int{
 const usage="usage: cifleet-inspect checkpoint-status --generation ID --revision N < checkpoint.json"
 if len(args)==1&&(args[0]=="--help"||args[0]=="-h"){fmt.Fprintln(out,usage);return 0}
 if len(args)==0||args[0]!="checkpoint-status"{fmt.Fprintln(errOut,usage);return 2}
 flags:=flag.NewFlagSet("checkpoint-status",flag.ContinueOnError)
 flags.SetOutput(io.Discard)
 generation:=flags.String("generation","","expected inventory generation")
 revision:=flags.Int64("revision",0,"durable checkpoint revision")
 if err:=flags.Parse(args[1:]);err!=nil||flags.NArg()!=0||*generation==""||*revision<=0{
  fmt.Fprintln(errOut,usage);return 2
 }
 // Limit before allocating; require EOF and exact canonical JSON payload.
 raw,err:=io.ReadAll(io.LimitReader(in,maxInputBytes+1))
 if err!=nil||len(raw)>maxInputBytes{
  fmt.Fprintln(errOut,"checkpoint input unavailable");return 1
 }
 status,err:=management.InspectStatus(raw,*revision,*generation,clock())
 if err!=nil{fmt.Fprintln(errOut,"historical checkpoint status unavailable");return 1}
 if err:=json.NewEncoder(out).Encode(status);err!=nil{
  fmt.Fprintln(errOut,"status output unavailable");return 1
 }
 return 0
}

func main(){os.Exit(run(os.Args[1:],os.Stdin,os.Stdout,os.Stderr,time.Now))}
