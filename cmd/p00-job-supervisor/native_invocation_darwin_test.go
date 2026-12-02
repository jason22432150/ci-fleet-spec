//go:build darwin

package main

import "testing"

func TestApprovedNativeInvocationHostGuard(t *testing.T){
 if runApprovedNativeInvocation("/tmp/untrusted",nil,nil,nil)==nil{t.Fatal("untrusted invocation")}
}
