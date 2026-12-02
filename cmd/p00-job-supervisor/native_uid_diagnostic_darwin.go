//go:build darwin

package main

import (
 "errors"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

// This fixed read-only diagnostic is deliberately separate from native
// preparation, approval, JIT handoff and cleanup. It accepts no arbitrary
// UID, command, PID or path. It never writes an evidence or stage file.
func observeDedicatedNativeUID(exe,root string)(poc.NativeUIDObservation,error){
 if root!=poc.NativeSupervisorEvidenceRoot || !isolatedSupervisorHost(exe){
  return poc.NativeUIDObservation{},errors.New("native UID diagnostic requires protected installed supervisor")
 }
 return observeDedicatedUID(lookupIsolatedRunner,poc.ObserveNativeUID)
}

// Compare dedicated account identity on both sides of the observation.
// The equality is a consistency check only: it is not a UID lease, lock,
// account-membership fence or guarantee that no process can start.
func observeDedicatedUID(lookup func()(isolatedRunnerIdentity,error),observe func(uint64)(poc.NativeUIDObservation,error))(poc.NativeUIDObservation,error){
 deny:=errors.New("native UID diagnostic unavailable")
 if lookup==nil || observe==nil{return poc.NativeUIDObservation{},deny}
 before,err:=lookup()
 if err!=nil || !before.valid() || before.gid==80{return poc.NativeUIDObservation{},deny}
 v,err:=observe(uint64(before.uid))
 if err!=nil || !v.Valid(){return poc.NativeUIDObservation{},deny}
 after,err:=lookup()
 if err!=nil || after!=before{return poc.NativeUIDObservation{},deny}
 return v,nil
}
