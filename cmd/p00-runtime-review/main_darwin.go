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
 if len(args)!=0{return errors.New("runtime review accepts no arguments")}
 ctx,cancel:=context.WithTimeout(context.Background(),10*time.Minute);defer cancel()
 v,err:=poc.ReviewRetainedNativeRuntime(ctx,os.Stdin)
 if encodeErr:=json.NewEncoder(os.Stdout).Encode(v);encodeErr!=nil{return encodeErr}
 return err
}
func main(){
 if err:=run(os.Args[1:]);err!=nil{fmt.Fprintln(os.Stderr,"P00 runtime review:",err);os.Exit(1)}
}
