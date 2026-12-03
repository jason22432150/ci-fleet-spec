//go:build darwin

package main

import "testing"

func TestRuntimeInspectRejectsArgumentsAndUninstalledBinary(t *testing.T){
 for _,args:=range [][]string{{"-supervise-native"},{"-inspect-native-runtime"},{"/tmp"},{}}{
  if run(args)==nil{t.Fatal("untrusted diagnostic invocation accepted")}
 }
}
