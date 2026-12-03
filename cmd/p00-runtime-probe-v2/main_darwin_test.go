//go:build darwin

package main

import "testing"

func TestRuntimeProbeV2RejectArguments(t *testing.T){
 if run([]string{"--reuse"})==nil{t.Fatal("arguments accepted")}
}
