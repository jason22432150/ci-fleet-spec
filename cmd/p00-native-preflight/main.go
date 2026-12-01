package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"runtime"

	"github.com/jason22432150/ci-fleet-spec/internal/poc"
)
type evidence struct {
	Package poc.RunnerPackage `json:"package"`
	ArchiveVerified bool `json:"archive_verified"`
	NativeExecutionVerified bool `json:"native_execution_verified"`
}
func main(){
	archive:=flag.String("archive","","local official runner archive (no extraction or execution)")
	describe:=flag.Bool("describe",false,"show pinned package for this Go process platform")
	flag.Parse()
	if flag.NArg()!=0 || (*describe==(*archive!="")){
		fmt.Fprintln(os.Stderr,"P00 native preflight: select exactly one of -describe or -archive")
		os.Exit(1)
	}
	p,err:=poc.PinnedRunnerPackage(runtime.GOOS,runtime.GOARCH)
	if err!=nil{fmt.Fprintln(os.Stderr,"P00 native preflight:",err);os.Exit(1)}
	out:=evidence{Package:p}
	if *archive!=""{
		if err:=poc.VerifyPinnedRunnerArchive(*archive,runtime.GOOS,runtime.GOARCH);err!=nil{fmt.Fprintln(os.Stderr,"P00 native preflight:",err);os.Exit(1)}
		out.ArchiveVerified=true
	}
	if err:=json.NewEncoder(os.Stdout).Encode(out);err!=nil{os.Exit(1)}
}
