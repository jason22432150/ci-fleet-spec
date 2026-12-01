//go:build darwin || linux

package main

import (
 "bytes"
 "errors"
 "io"
 "os"
 "syscall"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

const maxDetachedFrame=65536

// An exact opaque printable value followed by LF and EOF. Truncated writes,
// extra frames and STOP frames are rejected, not accepted as a launch.
func readDetachedFrame(r io.Reader)(string,error){
 deny:=errors.New("invalid detached handoff frame")
 raw,err:=io.ReadAll(io.LimitReader(r,maxDetachedFrame+2))
 if err!=nil || len(raw)<2 || len(raw)>maxDetachedFrame+1 || raw[len(raw)-1]!='\n'{return "",deny}
 v,err:=poc.ReadNativeHandoff(bytes.NewReader(raw[:len(raw)-1]))
 if err!=nil{return "",deny}
 return v,nil
}

// Only fixed internal modes call this primitive. Secret material is never in
// the supervisor's argv, environment, file, stdout or stderr. The write
// deadline is for credential transfer only, never for the Runner lifetime.
// Once a process was started, ambiguous handoff retains the reservation;
// there is no retry, Wait or kill path in the manager.
func detachWithFrame(exe,mode,dir,value string)error{
 deny:=errors.New("detached supervisor handoff failed; retain reservation")
 if mode!="-supervise-probe" && mode!="-supervise-native"{return deny}
 if len(value)==0 || len(value)>maxDetachedFrame{return deny}
 if _,err:=poc.ReadNativeHandoff(bytes.NewBufferString(value));err!=nil{return deny}
 if mode=="-supervise-probe" && value!=poc.NativeProbeValue{return deny}
 if mode=="-supervise-native" && value==poc.NativeProbeValue{return deny}
 rd,wr,err:=os.Pipe()
 if err!=nil{return deny}
 defer rd.Close()
 defer wr.Close()
 if wr.SetWriteDeadline(time.Now().Add(10*time.Second))!=nil{return deny}
 cmd:=syntheticCommand(exe,mode,dir)
 cmd.Stdin=rd
 cmd.SysProcAttr=&syscall.SysProcAttr{Setsid:true}
 if err:=cmd.Start();err!=nil{return deny}
 _=rd.Close()
 n,writeErr:=io.WriteString(wr,value+"\n")
 closeErr:=wr.Close()
 releaseErr:=cmd.Process.Release()
 if writeErr!=nil || n!=len(value)+1 || closeErr!=nil || releaseErr!=nil{return deny}
 return nil
}
