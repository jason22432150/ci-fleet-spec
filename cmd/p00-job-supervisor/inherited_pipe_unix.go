//go:build darwin || linux

package main

import (
 "errors"
 "io"
 "os"
 "syscall"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

// os.Stdin inherited across exec need not have a Go runtime poller, so
// SetReadDeadline on it may fail. Use the actual pipe descriptor in
// nonblocking mode with a bounded wait instead. No goroutine, background
// read, or change to the Runner lifetime. The caller exclusively owns
// the read end and closes it before starting the Listener.
type inheritedPipeReader struct{
 fd int
 deadline time.Time
}
func(r inheritedPipeReader)Read(p []byte)(int,error){
 if len(p)==0{return 0,nil}
 for{
  remaining:=time.Until(r.deadline)
  if remaining<=0{return 0,os.ErrDeadlineExceeded}
  n,err:=syscall.Read(r.fd,p)
  // Never accept data or EOF observed after the deadline.
  if !time.Now().Before(r.deadline){return 0,os.ErrDeadlineExceeded}
  if err==nil{
   if n==0{return 0,io.EOF}
   return n,nil
  }
  if err==syscall.EINTR{continue}
  if err!=syscall.EAGAIN && err!=syscall.EWOULDBLOCK{return 0,errors.New("inherited pipe read failed")}
  pause:=5*time.Millisecond
  if remaining<pause{pause=remaining}
  time.Sleep(pause)
 }
}

// Only the inherited FD0 pipe is accepted. The deadline is a credential
// transfer deadline, not a job timeout. Do not restore blocking mode:
// no other consumer shares this read end and the caller closes it.
func readInheritedDetachedFrame(input *os.File,deadline time.Time)(string,error){
 deny:=errors.New("invalid or expired inherited handoff")
 now:=time.Now()
 if input==nil || !deadline.After(now) || deadline.After(now.Add(10*time.Second)){return "",deny}
 fd:=input.Fd()
 if fd!=0{return "",deny}
 info,err:=input.Stat()
 if err!=nil || info.Mode()&os.ModeNamedPipe==0{return "",deny}
 if syscall.SetNonblock(int(fd),true)!=nil{return "",deny}
 value,err:=readDetachedFrame(inheritedPipeReader{fd:int(fd),deadline:deadline})
 if err!=nil || !time.Now().Before(deadline){return "",deny}
 return value,nil
}

// Candidate native job handoff policy, separate from the synthetic probe
// and the opaque transport reader. The real service-issued JIT schema
// remains unverified; acceptance is not a launch permit.
func readInheritedNativeJIT(input *os.File,deadline time.Time)(string,error){
 deny:=errors.New("invalid or expired native JIT handoff; retain reservation")
 value,err:=readInheritedDetachedFrame(input,deadline)
 if err!=nil || poc.ValidateNativeJITLayout(value)!=nil || !time.Now().Before(deadline){return "",deny}
 return value,nil
}
