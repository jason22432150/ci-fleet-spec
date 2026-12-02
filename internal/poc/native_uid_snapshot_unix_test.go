//go:build darwin || linux

package poc

import (
 "bytes"
 "context"
 "errors"
 "io"
 "os/exec"
 "strconv"
 "strings"
 "testing"
 "time"
)

const syntheticUIDSnapshotLimit = 1 << 20

// Test-only numeric snapshot. Never log raw ps output, argv, environment,
// or unrelated process identities. A snapshot is not a containment proof.
type syntheticUIDRow struct{pid, effective, real uint64}

func parseSyntheticUIDSnapshot(raw []byte)([]syntheticUIDRow,error){
 deny:=errors.New("synthetic UID observation invalid")
 if len(raw)==0 || len(raw)>syntheticUIDSnapshotLimit || raw[len(raw)-1]!='\n'{return nil,deny}
 var rows []syntheticUIDRow
 seen:=map[uint64]bool{}
 for _,line:=range strings.Split(string(raw[:len(raw)-1]),"\n"){
  fields:=strings.Fields(line)
  if len(fields)!=3{return nil,deny}
  var v [3]uint64
  for i,f:=range fields{
   n,err:=strconv.ParseUint(f,10,32)
   if err!=nil || strconv.FormatUint(n,10)!=f{return nil,deny}
   v[i]=n
  }
  // Darwin may include kernel_task (PID 0, UID 0); never match it
  // as a user process, but accept the legitimate numeric kernel row.
  if (v[0]==0 && (v[1]!=0 || v[2]!=0)) || seen[v[0]]{return nil,deny}
  seen[v[0]]=true
  rows=append(rows,syntheticUIDRow{v[0],v[1],v[2]})
 }
 return rows,nil
}

type syntheticUIDBuffer struct{bytes.Buffer}
func(b *syntheticUIDBuffer)Write(p []byte)(int,error){
 if len(p)>syntheticUIDSnapshotLimit-b.Len(){return 0,errors.New("synthetic UID snapshot limit")}
 return b.Buffer.Write(p)
}

func observeSyntheticUIDSnapshot()([]syntheticUIDRow,error){
 ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
 defer cancel()
 cmd:=exec.CommandContext(ctx,"/bin/ps","-A","-o","pid=","-o","uid=","-o","ruid=")
 cmd.Dir="/"
 cmd.Env=[]string{"PATH=/usr/bin:/bin","LC_ALL=C"}
 var out syntheticUIDBuffer
 cmd.Stdout=&out
 cmd.Stderr=io.Discard
 if cmd.Run()!=nil{return nil,errors.New("synthetic UID observation unavailable")}
 return parseSyntheticUIDSnapshot(out.Bytes())
}

func syntheticUIDMatches(rows []syntheticUIDRow,pid,uid uint64)bool{
 for _,r:=range rows{
  if pid>0 && r.pid==pid && (r.effective==uid || r.real==uid){return true}
 }
 return false
}

func TestSyntheticUIDSnapshotParser(t *testing.T){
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
  {"noncanonical","010 502 502\n",false},
  {"oversize",strings.Repeat("x",syntheticUIDSnapshotLimit+1),false},
 }{t.Run(tc.name,func(t *testing.T){
  rows,err:=parseSyntheticUIDSnapshot([]byte(tc.raw))
  if (err==nil)!=tc.valid{t.Fatal("unexpected numeric snapshot decision")}
  if tc.valid && (!syntheticUIDMatches(rows,10,502) || !syntheticUIDMatches(rows,11,502) || syntheticUIDMatches(rows,12,502) || syntheticUIDMatches(rows,10,503) || syntheticUIDMatches(rows,0,0)){t.Fatal("UID matching failed")}
 })}
}
