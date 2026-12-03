//go:build darwin

package main

import (
 "testing"
 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

func TestVersionOnlyProbeRejectArguments(t *testing.T){
 for _,args:=range [][]string{nil,{"--reuse"},{poc.NativeRuntimeProbeV2RiskAcceptance},{"--accept-live-job"},{poc.NativeVersionOnlyRiskAcceptance,"--reuse"},{poc.NativeVersionOnlyRiskAcceptance+" "}}{
  err:=run(args)
  if err==nil||err.Error()!="explicit version-only diagnostic risk acceptance required"{t.Fatal("arguments accepted")}
 }
}
