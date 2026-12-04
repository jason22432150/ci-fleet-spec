package main

import (
 "bytes"
 "encoding/json"
 "errors"
 "io"
 "strings"
 "testing"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/capacity"
 "github.com/jason22432150/ci-fleet-spec/internal/management"
)

type failedReader struct{}
func(failedReader)Read([]byte)(int,error){return 0,errors.New("private-reader-error")}
type failedWriter struct{}
func(failedWriter)Write([]byte)(int,error){return 0,errors.New("private-writer-error")}

type zeroReader struct{}
func(zeroReader)Read(p []byte)(int,error){clear(p);return len(p),nil}

func TestInspectCLI(t *testing.T){
 now:=time.Date(2026,12,4,0,0,0,0,time.UTC)
 cp:=capacity.Checkpoint{Version:1,Generation:"private-generation",LastNow:now,
 Baseline:capacity.LedgerConfig{MaxAge:time.Minute},Entries:[]capacity.CheckpointEntry{}}
 raw,err:=capacity.EncodeCheckpoint(cp);if err!=nil{t.Fatal(err)}
 args:=[]string{"checkpoint-status","--generation","private-generation","--revision","1"}
 var out,stderr bytes.Buffer
 if code:=run(args,bytes.NewReader(raw),&out,&stderr,func()time.Time{return now});code!=0||stderr.Len()!=0{t.Fatal("CLI failed",code,stderr.String())}
 var got management.Status
 if err:=json.Unmarshal(out.Bytes(),&got);err!=nil||got.SchemaVersion!=1||got.LiveStatusKnown||got.AdmissionAllowed||
 got.ReleaseAllowed||got.CleanupAllowed||got.ReservationRecords!=0||strings.Contains(out.String(),"private-"){t.Fatal("unsafe JSON",err)}
 for _,tc:=range []struct{name string;args []string;in io.Reader;want int}{
 {"missing command",nil,strings.NewReader(""),2},
 {"unknown command",[]string{"private-command"},strings.NewReader(""),2},
 {"missing revision",[]string{"checkpoint-status","--generation","private-generation"},bytes.NewReader(raw),2},
 {"unknown flag",append(append([]string(nil),args...),"--private-flag"),bytes.NewReader(raw),2},
 {"extra operand",append(append([]string(nil),args...),"private-path"),bytes.NewReader(raw),2},
 {"invalid data",args,strings.NewReader("private-secret"),1},
 {"input error",args,failedReader{},1},
 {"oversized input",args,zeroReader{},1},
 }{t.Run(tc.name,func(t *testing.T){
  var out,stderr bytes.Buffer
  code:=run(tc.args,tc.in,&out,&stderr,func()time.Time{return now})
  if code!=tc.want||out.Len()!=0||stderr.Len()==0||strings.Contains(stderr.String(),"private-"){t.Fatal("unsafe failure",code,stderr.String())}
 })}
 stderr.Reset()
 if code:=run(args,bytes.NewReader(raw),failedWriter{},&stderr,func()time.Time{return now});code!=1||strings.Contains(stderr.String(),"private-"){t.Fatal("output error",code)}
 out.Reset();stderr.Reset()
 if code:=run([]string{"--help"},strings.NewReader(""),&out,&stderr,func()time.Time{return now});code!=0||!strings.Contains(out.String(),"checkpoint-status")||stderr.Len()!=0{t.Fatal("help")}
}
