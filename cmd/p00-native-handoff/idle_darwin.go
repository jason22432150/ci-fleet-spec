//go:build darwin

package main

import (
 "bufio"
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "io"
 "os"
 "os/exec"
 "os/signal"
 "path/filepath"
 "syscall"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

func cleanNativeEnv()[]string{return []string{"HOME=/Users/cifleet","USER=cifleet","LOGNAME=cifleet","PATH=/usr/bin:/bin:/usr/sbin:/sbin"}}

func privateOwnedDir(path string)bool{
 info,err:=os.Lstat(path)
 if err!=nil || !info.IsDir() || info.Mode().Perm()!=0700{return false}
 st,ok:=info.Sys().(*syscall.Stat_t)
 return ok && int(st.Uid)==os.Getuid()
}

func prepareIdleRunner(exe string)error{
 stage:=filepath.Dir(exe)
 archive:=filepath.Join(stage,"archive.tar.gz")
 if err:=poc.VerifyPinnedRunnerArchive(archive,"darwin","amd64");err!=nil{return errors.New("idle archive verification failed")}
 dir:=filepath.Join(stage,"idle-runner")
 syscall.Umask(0077)
 if err:=os.Mkdir(dir,0700);err!=nil{return errors.New("fresh idle-runner directory required; retain existing directory")}
 ctx,cancel:=context.WithTimeout(context.Background(),40*time.Second)
 defer cancel()
 cmd:=exec.CommandContext(ctx,"/usr/bin/tar","-xzf",archive,"-C",dir)
 cmd.Env=cleanNativeEnv()
 cmd.Stdout=io.Discard
 cmd.Stderr=io.Discard
 if err:=cmd.Run();err!=nil{return errors.New("idle extraction failed; retain directory")}
 cmd=exec.CommandContext(ctx,filepath.Join(dir,"bin","Runner.Listener"),"--version")
 cmd.Dir=dir
 cmd.Env=cleanNativeEnv()
 cmd.Stderr=io.Discard
 raw,err:=cmd.Output()
 if err!=nil || string(raw)!="2.338.2\n"{return errors.New("idle runner version check failed; retain directory")}
 return json.NewEncoder(os.Stdout).Encode(map[string]bool{"prepared":true})
}

type idleProcessEvidence struct{
 Started bool `json:"started"`
 StopRequested bool `json:"stop_requested"`
 Exited bool `json:"exited"`
 ExitZero bool `json:"exit_zero"`
}

func runIdleRunner(exe string)error{
 dir:=filepath.Join(filepath.Dir(exe),"idle-runner")
 if !privateOwnedDir(dir){return errors.New("prepared private idle directory required")}
 // A one-shot marker is never reused, even after failure.
 marker,err:=os.OpenFile(filepath.Join(dir,".p00-started"),os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
 if err!=nil{return errors.New("idle directory already used; retain resources")}
 if err:=marker.Close();err!=nil{return errors.New("idle marker failed")}
 syscall.Umask(0077)
 input:=bufio.NewReaderSize(os.Stdin,65537)
 line,err:=input.ReadSlice('\n')
 if err!=nil || len(line)<2{return errors.New("invalid idle handoff frame")}
 config,err:=poc.ReadNativeHandoff(io.LimitReader(bytes.NewReader(line[:len(line)-1]),65536))
 if err!=nil || config==poc.NativeProbeValue{return errors.New("invalid idle handoff")}
 binary:=filepath.Join(dir,"bin","Runner.Listener")
 canonical,err:=filepath.EvalSymlinks(binary)
 if err!=nil || canonical!=binary{return errors.New("idle executable path invalid")}
 cmd:=exec.Command(binary,"run")
 cmd.Dir=dir
 cmd.Env=poc.NativeRunnerEnv(config)
 cmd.Stdout=io.Discard
 cmd.Stderr=io.Discard
 // No job stdin or management env; official Runner creates private credentials.
 sig:=make(chan os.Signal,1)
 signal.Notify(sig,syscall.SIGTERM,os.Interrupt)
 defer signal.Stop(sig)
 if err:=cmd.Start();err!=nil{return errors.New("idle listener start failed")}
 config=""
 cmd.Env=nil
 done:=make(chan error,1)
 go func(){done<-cmd.Wait()}()
 e:=idleProcessEvidence{Started:true}
 stop:=make(chan bool,1)
 go func(){_,err:=input.ReadByte();stop<-err==io.EOF}()
 timer:=time.NewTimer(100*time.Second)
 defer timer.Stop()
 select{
 case <-done:return errors.New("idle listener exited before stop")
 case <-sig:
 case <-timer.C:
 case e.StopRequested=<-stop:
 }
 if err:=cmd.Process.Signal(syscall.SIGTERM);err!=nil{
  _=cmd.Process.Kill();<-done
  return errors.New("idle listener stop failed")
 }
 grace:=time.NewTimer(40*time.Second)
 defer grace.Stop()
 select{
 case err:=<-done:
  e.Exited=true
  e.ExitZero=err==nil
 case <-grace.C:
  _=cmd.Process.Kill()
  <-done
  return errors.New("idle listener forced stop; retain resources")
 }
 if !e.StopRequested || !e.ExitZero{return errors.New("idle listener exit not confirmed graceful; retain resources")}
 return json.NewEncoder(os.Stdout).Encode(e)
}
