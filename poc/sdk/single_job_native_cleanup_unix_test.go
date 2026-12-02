//go:build darwin || linux

package sdk

import (
 "testing"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

func TestNativeCleanupWithoutContainment(t *testing.T){
 for _,tc:=range []struct{name string;input,want poc.CleanupDecision}{
  {"offline candidate",poc.ReviewCandidate,poc.Quarantine},
  {"already quarantined",poc.Quarantine,poc.Quarantine},
  {"active runner",poc.Retain,poc.Retain},
  {"unknown decision",poc.CleanupDecision("future-decision"),poc.Quarantine},
  {"empty decision","",poc.Quarantine},
 }{t.Run(tc.name,func(t *testing.T){
  if got:=nativeCleanupWithoutContainment(tc.input);got!=tc.want{t.Fatal("unsafe native cleanup review decision")}
 })}
}
