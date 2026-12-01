//go:build darwin || linux

package main

import (
 "errors"
 "io"
 "strings"
 "testing"
 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

type failingFrameReader struct{}
func(failingFrameReader)Read([]byte)(int,error){return 0,errors.New("synthetic read failure")}

func TestDetachedHandoffFrame(t *testing.T){
 for _,tc:=range []struct{name,raw string;want bool}{
  {"synthetic",poc.NativeProbeValue+"\n",true},
  {"opaque","Y29uZmlnPQ==\n",true},
  {"maximum",strings.Repeat("A",maxDetachedFrame)+"\n",true},
  {"missing newline","YQ==",false},
  {"empty","\n",false},
  {"extra frame","YQ==\nYg==\n",false},
  {"trailing bytes","YQ==\nx",false},
  {"control","Y\x00Q==\n",false},
  {"CRLF","YQ==\r\n",false},
  {"oversize",strings.Repeat("A",maxDetachedFrame+1)+"\n",false},
 }{t.Run(tc.name,func(t *testing.T){
  got,err:=readDetachedFrame(strings.NewReader(tc.raw))
  if (err==nil)!=tc.want || tc.want && got!=strings.TrimSuffix(tc.raw,"\n"){t.Fatal("invalid frame decision")}
 })}
 if _,err:=readDetachedFrame(failingFrameReader{});err==nil{t.Fatal("read failure accepted")}
 if _,err:=readDetachedFrame(io.LimitReader(strings.NewReader("YQ==\n"),4));err==nil{t.Fatal("partial read accepted")}
 if err:=detachWithFrame("/nonexistent","-other","/nonexistent","opaque");err==nil{t.Fatal("arbitrary mode accepted")}
 if err:=detachWithFrame("/nonexistent","-supervise-native","/nonexistent",poc.NativeProbeValue);err==nil{t.Fatal("synthetic credential accepted for native launch")}
}
