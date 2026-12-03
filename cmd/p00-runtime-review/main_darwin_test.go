//go:build darwin

package main

import "testing"

func TestRuntimeReviewRejectArguments(t *testing.T){
 if run([]string{"--repair"})==nil{t.Fatal("arguments accepted")}
}
