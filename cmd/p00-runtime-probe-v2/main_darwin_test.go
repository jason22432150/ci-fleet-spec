//go:build darwin

package main

import (
 "testing"
 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

func TestRuntimeProbeV2RejectArguments(t *testing.T){
 for _,args:=range [][]string{nil,{"--reuse"},{"--accept-live-job"},{poc.NativeRuntimeProbeV2RiskAcceptance,"--reuse"},{poc.NativeRuntimeProbeV2RiskAcceptance+" "}}{
  err:=run(args)
  if err==nil || err.Error()!="explicit diagnostic-only same-UID risk acceptance required"{t.Fatal("arguments accepted")}
 }
}
