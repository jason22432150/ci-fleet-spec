package main

import (
 "fmt"
 "os"
 "github.com/jason22432150/ci-fleet-spec/internal/agentidentity"
)

func main(){
 if agentidentity.RunHostedHeartbeatExecutable(os.Args[1:],os.Stdin,os.Stdout)!=nil{
  fmt.Fprintln(os.Stderr,"agent fixture unavailable")
  os.Exit(1)
 }
}
