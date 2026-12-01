package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/jason22432150/ci-fleet-spec/internal/poc"
)

func main(){
	appID:=flag.String("app-id","","GitHub App ID or Client ID")
	key:=flag.String("private-key","","local PEM file path (not key contents)")
	flag.Parse()
	ctx,cancel:=context.WithTimeout(context.Background(),time.Minute)
	defer cancel()
	evidence,err:=poc.CheckSandboxApp(ctx,*appID,*key)
	if err!=nil{fmt.Fprintln(os.Stderr,"P00 app scope:",err);os.Exit(1)}
	if json.NewEncoder(os.Stdout).Encode(evidence)!=nil{os.Exit(1)}
}
