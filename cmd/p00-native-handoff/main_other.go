//go:build !darwin

package main

import (
	"fmt"
	"os"
)

func main(){
	fmt.Fprintln(os.Stderr,"P00 handoff: synthetic OS-account probe currently supports macOS only")
	os.Exit(1)
}
