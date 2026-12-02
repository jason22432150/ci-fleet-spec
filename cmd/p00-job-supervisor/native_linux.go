//go:build linux

package main

import "errors"

func prepareNative(exe,root string)error{
 return errors.New("native job preparation currently requires dedicated macOS x64 stage")
}

func runNativeIsolationMode(mode,arg string)error{
 return errors.New("native isolation probe requires installed macOS x64 supervisor")
}
