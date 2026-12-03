//go:build darwin

package main

import (
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "os"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

func run(args []string)error{
 if len(args)!=1 || args[0]!=poc.NativeRuntimeProbeV2RiskAcceptance{return errors.New("explicit diagnostic-only same-UID risk acceptance required")}
 ctx,cancel:=context.WithTimeout(context.Background(),10*time.Minute);defer cancel()
 v,err:=poc.ProbeNativePinnedRuntimeV2(ctx,os.Stdin,args[0])
 if encodeErr:=json.NewEncoder(os.Stdout).Encode(v);encodeErr!=nil{return encodeErr}
 return err
}
func main(){
 if err:=run(os.Args[1:]);err!=nil{fmt.Fprintln(os.Stderr,"P00 runtime probe v2:",err);os.Exit(1)}
}
