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
 "time"
)

const nativeUIDSnapshotLimit = 1 << 20
const nativeUIDSnapshotRows = 16384

// Internal diagnostic-only numeric snapshot. Never log raw ps output, argv, environment,
// or unrelated process identities. A snapshot is not a containment proof.
type nativeUIDRow struct{pid, effective, real uint64}

func parseNativeUIDSnapshot(raw []byte)([]nativeUIDRow,error){
 deny:=errors.New("native UID observation invalid")
 if len(raw)==0 || len(raw)>nativeUIDSnapshotLimit || raw[len(raw)-1]!='\n'{return nil,deny}
 var rows []nativeUIDRow
 seen:=map[uint64]bool{}
 lines:=strings.Split(string(raw[:len(raw)-1]),"\n")
 if len(lines)>nativeUIDSnapshotRows{return nil,deny}
 for _,line:=range lines{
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
  if v[0]>2147483647 || (v[0]==0 && (v[1]!=0 || v[2]!=0)) || seen[v[0]]{return nil,deny}
  seen[v[0]]=true
  rows=append(rows,nativeUIDRow{v[0],v[1],v[2]})
 }
 return rows,nil
}

type nativeUIDBuffer struct{data bytes.Buffer}
func(b *nativeUIDBuffer)Write(p []byte)(int,error){
 if len(p)>nativeUIDSnapshotLimit-b.data.Len(){return 0,errors.New("native UID snapshot limit")}
 return b.data.Write(p)
}

func observeNativeUIDSnapshot()([]nativeUIDRow,error){
 ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
 defer cancel()
 cmd:=exec.CommandContext(ctx,"/bin/ps","-A","-o","pid=","-o","uid=","-o","ruid=")
 cmd.Dir="/"
 cmd.Env=[]string{"PATH=/usr/bin:/bin","LC_ALL=C"}
 var out nativeUIDBuffer
 cmd.Stdout=&out
 cmd.Stderr=io.Discard
 if cmd.Run()!=nil{return nil,errors.New("native UID observation unavailable")}
 return parseNativeUIDSnapshot(out.data.Bytes())
}

func nativeUIDMatches(rows []nativeUIDRow,pid,uid uint64)bool{
 for _,r:=range rows{
  if pid>0 && r.pid==pid && (r.effective==uid || r.real==uid){return true}
 }
 return false
}


// NativeUIDObservation is a point-in-time diagnostic, not a process fence.
// A zero count cannot authorize launch, cleanup, restart or UID reuse.
type NativeUIDObservation struct {
 MatchingProcesses int `json:"matching_processes"`
 RealMatches int `json:"real_matches"`
 EffectiveMatches int `json:"effective_matches"`
 SnapshotOnly bool `json:"snapshot_only"`
}

func summarizeNativeUIDSnapshot(rows []nativeUIDRow, uid uint64)(NativeUIDObservation,error){
 var out NativeUIDObservation
 if uid==0 || uid>2147483647 || len(rows)==0 || len(rows)>nativeUIDSnapshotRows{return out,errors.New("native UID observation invalid")}
 out.SnapshotOnly=true
 for _,r:=range rows{
  if r.pid==0{continue}
  if r.real==uid{out.RealMatches++}
  if r.effective==uid{out.EffectiveMatches++}
  if r.real==uid || r.effective==uid{out.MatchingProcesses++}
 }
 return out,nil
}

// Valid checks only the count schema, not the completeness of a snapshot.
func(o NativeUIDObservation)Valid()bool{
 return o.SnapshotOnly && o.MatchingProcesses>=0 &&
  o.MatchingProcesses<=nativeUIDSnapshotRows &&
  o.RealMatches>=0 && o.EffectiveMatches>=0 &&
  o.RealMatches<=o.MatchingProcesses && o.EffectiveMatches<=o.MatchingProcesses &&
  o.MatchingProcesses<=o.RealMatches+o.EffectiveMatches
}

// ObserveNativeUID returns only aggregate diagnostic counts. The caller
// must establish the dedicated nonroot identity and may not treat zero
// matching processes as a durable containment or launch/cleanup permit.
func ObserveNativeUID(uid uint64)(NativeUIDObservation,error){
 if uid==0 || uid>2147483647{return NativeUIDObservation{},errors.New("native UID observation invalid")}
 rows,err:=observeNativeUIDSnapshot()
 if err!=nil{return NativeUIDObservation{},err}
 return summarizeNativeUIDSnapshot(rows,uid)
}
