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
 if len(args)!=0{return errors.New("runtime inspection accepts no arguments")}
 ctx,cancel:=context.WithTimeout(context.Background(),60*time.Second);defer cancel()
 v,err:=poc.ObserveNativeRuntimeDiagnostic(ctx)
 if err!=nil{return err}
 return json.NewEncoder(os.Stdout).Encode(v)
}
func main(){
 if err:=run(os.Args[1:]);err!=nil{
  fmt.Fprintln(os.Stderr,"P00 runtime inspection:",err)
  os.Exit(1)
 }
}
