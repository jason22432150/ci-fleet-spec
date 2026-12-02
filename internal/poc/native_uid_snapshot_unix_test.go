//go:build darwin || linux

package poc

import (
 "strings"
 "testing"
)

func TestNativeUIDSnapshotParser(t *testing.T){
 for _,tc:=range []struct{name,raw string;valid bool}{
  {"numeric","  10 502 502\n 11 0 502\n",true},
  {"empty","",false},
  {"truncated","10 502 502",false},
  {"header","PID UID RUID\n",false},
  {"extra column","10 502 502 command\n",false},
  {"duplicate PID","10 502 502\n10 0 0\n",false},
  {"invalid zero PID","0 502 502\n",false},
  {"kernel row","0 0 0\n10 502 502\n11 0 502\n",true},
  {"negative UID","10 -1 502\n",false},
  {"overflow","10 4294967296 502\n",false},
  {"pid overflow","2147483648 502 502\n",false},
  {"too many rows",strings.Repeat("1 1 1\n",nativeUIDSnapshotRows+1),false},
  {"noncanonical","010 502 502\n",false},
  {"oversize",strings.Repeat("x",nativeUIDSnapshotLimit+1),false},
 }{t.Run(tc.name,func(t *testing.T){
  rows,err:=parseNativeUIDSnapshot([]byte(tc.raw))
  if (err==nil)!=tc.valid{t.Fatal("unexpected numeric snapshot decision")}
  if tc.valid && (!nativeUIDMatches(rows,10,502) || !nativeUIDMatches(rows,11,502) || nativeUIDMatches(rows,12,502) || nativeUIDMatches(rows,10,503) || nativeUIDMatches(rows,0,0)){t.Fatal("UID matching failed")}
 })}
}

func TestNativeUIDSnapshotSummary(t *testing.T){
 rows,err:=parseNativeUIDSnapshot([]byte("0 0 0\n10 502 502\n11 0 502\n12 502 503\n13 503 503\n"))
 if err!=nil{t.Fatal("fixture parse failed")}
 for _,tc:=range []struct{uid uint64;matching,real,effective int;valid bool}{
  {502,3,2,2,true},
  {503,2,2,1,true},
  {504,0,0,0,true},
  {0,0,0,0,false},
  {2147483648,0,0,0,false},
 }{
  got,err:=summarizeNativeUIDSnapshot(rows,tc.uid)
  if (err==nil)!=tc.valid{t.Fatal("unexpected UID summary decision")}
  if tc.valid && (!got.SnapshotOnly || got.MatchingProcesses!=tc.matching || got.RealMatches!=tc.real || got.EffectiveMatches!=tc.effective){t.Fatal("incorrect diagnostic counts")}
 }
 if _,err:=summarizeNativeUIDSnapshot(nil,502);err==nil{t.Fatal("missing snapshot accepted")}
 var b nativeUIDBuffer
 if n,err:=b.Write(make([]byte,nativeUIDSnapshotLimit));err!=nil || n!=nativeUIDSnapshotLimit{t.Fatal("valid buffer size rejected")}
 if n,err:=b.Write([]byte{1});err==nil || n!=0 || b.data.Len()!=nativeUIDSnapshotLimit{t.Fatal("overflow accepted")}
}
