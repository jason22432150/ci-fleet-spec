//go:build !darwin

package main

import (
 "fmt"
 "os"
)

func main(){
 fmt.Fprintln(os.Stderr,"P00 runtime inspection requires dedicated Intel macOS host")
 os.Exit(1)
}
