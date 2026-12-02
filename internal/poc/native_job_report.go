package poc

import (
 "bufio"
 "bytes"
 "encoding/json"
 "errors"
 "io"
)

const nativeReportLimit=1024

// Fixed two-frame protocol on a dedicated inherited pipe. The channel
// must be established by a trusted launcher and never passed to the
// Listener. This protocol is not authentication against the supervisor UID.
func WriteNativeJobStart(w io.Writer,s NativeJobStarted)error{
 if !MatchesNativeJobStart(s.Intent.Binding,s.Intent.SupervisorPID,s.Intent,s){return errors.New("invalid native start report")}
 return writeNativeReport(w,s)
}
func WriteNativeJobExit(w io.Writer,e NativeJobExited)error{
 s:=e.Start
 if !MatchesNativeJobExit(s.Intent.Binding,s.Intent.SupervisorPID,s.Intent,s,e){return errors.New("invalid native exit report")}
 return writeNativeReport(w,e)
}
func writeNativeReport(w io.Writer,v any)error{
 deny:=errors.New("native report write failed")
 if w==nil{return deny}
 raw,err:=json.Marshal(v)
 if err!=nil || len(raw)>=nativeReportLimit{return deny}
 raw=append(raw,'\n')
 n,err:=w.Write(raw)
 if err!=nil || n!=len(raw){return deny}
 return nil
}
func readNativeReport(r *bufio.Reader,v any)bool{
 raw,err:=r.ReadSlice('\n')
 if err!=nil || len(raw)<=1 || len(raw)>nativeReportLimit{return false}
 raw=raw[:len(raw)-1]
 if json.Unmarshal(raw,v)!=nil{return false}
 // The producer uses this exact fixed Go schema. Canonical comparison
 // rejects unknown or duplicate fields, nulls, aliases and extra bytes.
 canonical,err:=json.Marshal(v)
 return err==nil && bytes.Equal(raw,canonical)
}

// Only a complete ordered start, exit and EOF constitutes a report.
// No disk fallback; a valid report is not proof of descendant containment.
func ReadNativeJobReport(r io.Reader,b NativeJobBinding,pid int)(NativeJobExited,error){
 return ReadNativeJobReportStreaming(r,b,pid,nil)
}

// onStart runs synchronously after the validated first frame, before reading
// the exit frame. A start observation is not a complete report or ACK.
func ReadNativeJobReportStreaming(r io.Reader,b NativeJobBinding,pid int,onStart func(NativeJobStarted)error)(NativeJobExited,error){
 deny:=errors.New("native supervisor report incomplete or invalid")
 var start NativeJobStarted;var exit NativeJobExited
 if r==nil || !b.Valid() || pid<=1{return exit,deny}
 br:=bufio.NewReaderSize(r,nativeReportLimit+1)
 if !readNativeReport(br,&start) || !MatchesNativeJobStart(b,pid,start.Intent,start){return NativeJobExited{},deny}
 if onStart!=nil && onStart(start)!=nil{return NativeJobExited{},deny}
 if !readNativeReport(br,&exit) || !MatchesNativeJobExit(b,pid,start.Intent,start,exit){return NativeJobExited{},deny}
 if _,err:=br.ReadByte();err!=io.EOF{return NativeJobExited{},deny}
 return exit,nil
}
