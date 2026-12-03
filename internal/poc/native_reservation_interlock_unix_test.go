//go:build darwin || linux

package poc

import (
 "context"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "sync"
 "testing"
 "time"
)

func nativeReservationInterlockBinding()NativeJobBinding{
 return NativeJobBinding{RepositoryID:appSandboxID,SetID:7,RunID:99,RequestID:42,RunnerID:5,
  Label:"ci-fleet-p00-job-0123456789abcdef01234567",Commit:jobTestSHA,
  Stage:"p00-job-stage.Abc12345",ListenerSHA:strings.Repeat("a",64)}
}
func TestNativeReservationInterlock(t *testing.T){
 b:=nativeReservationInterlockBinding()
 owner:=nativeRuntimeOwner{502,20}
 for _,name:=range []string{"initialization first","publication first","version first","concurrent legacy","concurrent version","partial initialization","linked initialization","partial publication","linked publication","held lock","cancelled","contradictory records","separate process"}{t.Run(name,func(t *testing.T){
  parent,err:=filepath.EvalSymlinks(t.TempDir());if err!=nil{t.Fatal("fixture")}
  if os.Chmod(parent,0700)!=nil{t.Fatal("fixture mode")}
  ctx,cancel:=context.WithCancel(context.Background());defer cancel()
  uid:=os.Geteuid()
  initSlot,pubSlot:=filepath.Join(parent,nativeJITInitializationSlot),filepath.Join(parent,nativeRuntimePublicationSlot)
  init:=func()error{return reserveNativeJITInitialization(ctx,parent,b,owner,uid)}
  publish:=func(version bool)error{return reserveNativeRuntimePublicationKind(ctx,parent,b.Stage,b.ListenerSHA,owner,uid,version)}
  absent:=func(p string)bool{_,err:=os.Lstat(p);return os.IsNotExist(err)}
  verifyInit:=func()bool{return observeNativeJITInitialization(context.Background(),parent,b,owner,uid)==nativeJITInitializationReserved}
  verifyPub:=func(version bool)bool{return verifyNativeRuntimePublicationKind(context.Background(),parent,b.Stage,b.ListenerSHA,owner,uid,version)==nil}
  switch name{
  case "initialization first":
   if init()!=nil||!verifyInit()||publish(false)==nil||publish(true)==nil||!absent(pubSlot){t.Fatal("initialization did not exclude publication")}
  case "publication first","version first":
   version:=name=="version first"
   if publish(version)!=nil||!verifyPub(version)||init()==nil||!absent(initSlot){t.Fatal("publication did not exclude initialization")}
  case "concurrent legacy","concurrent version":
   version:=name=="concurrent version"
   var wg sync.WaitGroup
   winners:=make(chan string,2)
   start:=make(chan struct{})
   wg.Add(2)
   go func(){defer wg.Done();<-start;if init()==nil{winners<-"init"}}()
   go func(){defer wg.Done();<-start;if publish(version)==nil{winners<-"pub"}}()
   close(start);wg.Wait();close(winners)
   if len(winners)!=1{t.Fatal("not exactly one reservation")}
   if <-winners=="init"{
    if !verifyInit()||!absent(pubSlot){t.Fatal("invalid initialization winner")}
   }else if !verifyPub(version)||!absent(initSlot){t.Fatal("invalid publication winner")}
   if init()==nil||publish(false)==nil||publish(true)==nil{t.Fatal("replay accepted")}
  case "partial initialization","linked initialization":
   if name=="partial initialization"{if os.Mkdir(initSlot,0700)!=nil{t.Fatal("fixture")}}else if os.Symlink("missing",initSlot)!=nil{t.Fatal("fixture")}
   if init()==nil||publish(false)==nil||publish(true)==nil||!absent(pubSlot){t.Fatal("partial initialization bypass")}
  case "partial publication","linked publication":
   if name=="partial publication"{if os.Mkdir(pubSlot,0700)!=nil{t.Fatal("fixture")}}else if os.Symlink("missing",pubSlot)!=nil{t.Fatal("fixture")}
   if init()==nil||publish(false)==nil||publish(true)==nil||!absent(initSlot){t.Fatal("partial publication bypass")}
  case "held lock","separate process":
   lock,err:=lockNativeReservationParent(ctx,parent,uid);if err!=nil{t.Fatal("lock")}
   defer lock.Close()
   child:=func(mode string){
    bounded,stop:=context.WithTimeout(context.Background(),15*time.Second);defer stop()
    cmd:=exec.CommandContext(bounded,os.Args[0],"-test.run=^TestNativeReservationInterlockChild$","-test.count=1")
    cmd.Env=append(os.Environ(),"CIFLEET_TEST_INTERLOCK_PARENT="+parent,"CIFLEET_TEST_INTERLOCK_MODE="+mode)
    if cmd.Run()!=nil{t.Fatal("child reservation assertion failed")}
   }
   if name=="separate process"{child("blocked")}else if init()==nil||publish(false)==nil||publish(true)==nil{t.Fatal("held lock bypass")}
   if !absent(initSlot)||!absent(pubSlot){t.Fatal("blocked call mutated fixture")}
   if lock.Close()!=nil{t.Fatal("close")}
   if name=="separate process"{child("init")}else if init()!=nil{t.Fatal("post-lock reservation")}
   if !verifyInit()||publish(false)==nil||publish(true)==nil{t.Fatal("post-lock exclusion")}
  case "cancelled":
   cancel()
   if init()==nil||publish(false)==nil||publish(true)==nil||!absent(initSlot)||!absent(pubSlot){t.Fatal("cancelled mutation")}
  case "contradictory records":
   if publish(false)!=nil||!verifyPub(false){t.Fatal("publication")}
   // Deliberate fixture corruption models non-cooperating legacy writer.
   if os.Mkdir(initSlot,0700)!=nil{t.Fatal("fixture")}
   data,err:=encodeNativeJITInitialization(b,owner)
   if err!=nil||os.WriteFile(filepath.Join(initSlot,"intent.json"),data,0600)!=nil{t.Fatal("fixture")}
   if verifyInit()||verifyPub(false)||init()==nil||publish(true)==nil{t.Fatal("contradictory records accepted")}
  }
 })}
}

// Separate test process exercises OS-level contention. No host paths or
// production commands supplied; parent is the disposable test fixture.
func TestNativeReservationInterlockChild(t *testing.T){
 parent:=os.Getenv("CIFLEET_TEST_INTERLOCK_PARENT")
 mode:=os.Getenv("CIFLEET_TEST_INTERLOCK_MODE")
 if parent==""&&mode==""{return}
 if parent==""||(mode!="blocked"&&mode!="init"){t.Fatal("invalid test environment")}
 ctx:=context.Background()
 b:=nativeReservationInterlockBinding()
 owner:=nativeRuntimeOwner{502,20}
 uid:=os.Geteuid()
 err:=reserveNativeJITInitialization(ctx,parent,b,owner,uid)
 if mode=="init"{if err!=nil{t.Fatal("child initialization failed")};return}
 if err==nil||reserveNativeRuntimePublicationKind(ctx,parent,b.Stage,b.ListenerSHA,owner,uid,false)==nil||
  reserveNativeRuntimePublicationKind(ctx,parent,b.Stage,b.ListenerSHA,owner,uid,true)==nil{t.Fatal("child bypassed held lock")}
}
