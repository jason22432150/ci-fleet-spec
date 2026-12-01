//go:build linux

package main

import "errors"

func prepareNative(exe,root string)error{
 return errors.New("native job preparation currently requires dedicated macOS x64 stage")
}
