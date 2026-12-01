//go:build !darwin && !linux

package main

import (
 "fmt"
 "os"
)
func main(){fmt.Fprintln(os.Stderr,"P00 synthetic supervisor requires macOS or Linux");os.Exit(1)}
