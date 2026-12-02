//go:build darwin

package main

import (
 "errors"
 "testing"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

func TestDedicatedNativeUIDDiagnosticHostGate(t *testing.T){
 if _,err:=observeDedicatedNativeUID("/tmp/not-installed",poc.NativeSupervisorEvidenceRoot);err==nil{t.Fatal("untrusted executable accepted")}
 if _,err:=observeDedicatedNativeUID(poc.NativeSupervisorInstallPath,"/tmp");err==nil{t.Fatal("arbitrary path accepted")}
 if err:=runNativeIsolationMode("-observe-native-uid","/tmp");err==nil{t.Fatal("untrusted diagnostic CLI accepted")}
}

func TestDedicatedNativeUIDDiagnostic(t *testing.T){
 for _,name:=range []string{"zero matches","active","lookup failed","root uid","admin gid","snapshot error","invalid snapshot","uid changed","gid changed","second lookup failed"}{
  t.Run(name,func(t *testing.T){
   i:=isolatedRunnerIdentity{uid:502,gid:20}
   calls,observes:=0,0
   lookup:=func()(isolatedRunnerIdentity,error){
    calls++
    j:=i
    switch name{
    case "lookup failed":return j,errors.New("fixture lookup")
    case "root uid":j.uid=0
    case "admin gid":j.gid=80
    case "uid changed":if calls==2{j.uid++}
    case "gid changed":if calls==2{j.gid++}
    case "second lookup failed":if calls==2{return j,errors.New("fixture lookup")}
    }
    return j,nil
   }
   observe:=func(uid uint64)(poc.NativeUIDObservation,error){
    observes++
    if uid!=502{t.Fatal("unexpected diagnostic UID")}
    switch name{
    case "snapshot error":return poc.NativeUIDObservation{},errors.New("fixture snapshot")
    case "invalid snapshot":return poc.NativeUIDObservation{},nil
    case "active":return poc.NativeUIDObservation{MatchingProcesses:1,RealMatches:1,EffectiveMatches:1,SnapshotOnly:true},nil
    default:return poc.NativeUIDObservation{SnapshotOnly:true},nil
    }
   }
   got,err:=observeDedicatedUID(lookup,observe)
   want:=name=="zero matches" || name=="active"
   if (err==nil)!=want{t.Fatal("incorrect diagnostic decision")}
   if want && (!got.Valid() || calls!=2 || observes!=1){t.Fatal("incomplete diagnostic")}
   if !want && got!=(poc.NativeUIDObservation{}){t.Fatal("failed diagnostic returned counts")}
   if (name=="lookup failed" || name=="root uid" || name=="admin gid") && observes!=0{t.Fatal("invalid account observed")}
  })
 }
 if _,err:=observeDedicatedUID(nil,nil);err==nil{t.Fatal("missing dependencies accepted")}
}
