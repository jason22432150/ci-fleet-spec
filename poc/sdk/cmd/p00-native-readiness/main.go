package main

import (
 "context"
 "encoding/json"
 "flag"
 "fmt"
 "os"
 "time"

 "github.com/jason22432150/ci-fleet-spec/poc/sdk"
)

func main(){
 stage:=flag.String("stage","","exact prepared stage basename")
 pin:=flag.String("supervisor-sha256","","independently recorded installed supervisor SHA256")
 archive:=flag.String("archive","","absolute local pinned official archive path")
 full:=flag.Bool("full-package",false,"also compare complete staged tree and protected ACLs")
 flag.Parse()
 if flag.NArg()!=0 || *stage=="" || *pin=="" || *archive==""{
  fmt.Fprintln(os.Stderr,"P00 readiness: stage, supervisor-sha256 and archive required; read-only mode")
  os.Exit(1)
 }
 ctx,cancel:=context.WithTimeout(context.Background(),3*time.Minute);defer cancel()
 inspect:=sdk.InspectNativeReadiness
 if *full{inspect=sdk.InspectNativeFullReadiness}
 v,err:=inspect(ctx,*stage,*pin,*archive)
 if json.NewEncoder(os.Stdout).Encode(v)!=nil{os.Exit(1)}
 if err!=nil{fmt.Fprintln(os.Stderr,"P00 readiness:",err);os.Exit(1)}
}
