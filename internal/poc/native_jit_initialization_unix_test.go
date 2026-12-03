//go:build darwin || linux

package poc

import (
 "bytes"
 "context"
 "os"
 "path/filepath"
 "strings"
 "sync"
 "testing"
)

func TestNativeJITInitializationReservation(t *testing.T){
 b:=NativeJobBinding{RepositoryID:appSandboxID,SetID:7,RunID:99,RequestID:42,RunnerID:5,
  Label:"ci-fleet-p00-job-0123456789abcdef01234567",Commit:jobTestSHA,
  Stage:"p00-job-stage.Abc12345",ListenerSHA:strings.Repeat("a",64)}
 owner:=nativeRuntimeOwner{502,20}
 for _,name:=range []string{"valid","concurrent","partial","slot symlink","published","publication symlink","parent mode","invalid binding","admin gid","cancelled","tampered record","record symlink","hard link","record mode","extra entry"}{t.Run(name,func(t *testing.T){
  parent,err:=filepath.EvalSymlinks(t.TempDir());if err!=nil{t.Fatal("fixture path")}
  if os.Chmod(parent,0700)!=nil{t.Fatal("fixture mode")}
  ctx,cancel:=context.WithCancel(context.Background());defer cancel()
  uid:=os.Geteuid()
  slot:=filepath.Join(parent,nativeJITInitializationSlot)
  record:=filepath.Join(slot,"intent.json")
  binding,o:=b,owner
  reserve:=func(b NativeJobBinding,o nativeRuntimeOwner)error{return reserveNativeJITInitialization(ctx,parent,b,o,uid)}
  observe:=func(b NativeJobBinding,o nativeRuntimeOwner)nativeJITInitializationState{return observeNativeJITInitialization(ctx,parent,b,o,uid)}
  if observe(b,owner)!=nativeJITInitializationAbsent{t.Fatal("fresh state unverified")}
  switch name{
  case "partial":if os.Mkdir(slot,0700)!=nil{t.Fatal("fixture")}
  case "slot symlink":if os.Symlink("missing",slot)!=nil{t.Fatal("fixture")}
  case "published":if os.Mkdir(filepath.Join(parent,nativeRuntimePublicationSlot),0700)!=nil{t.Fatal("fixture")}
  case "publication symlink":if os.Symlink("missing",filepath.Join(parent,nativeRuntimePublicationSlot))!=nil{t.Fatal("fixture")}
  case "parent mode":if os.Chmod(parent,0755)!=nil{t.Fatal("fixture")}
  case "invalid binding":binding.RepositoryID++
  case "admin gid":o.gid=80
  case "cancelled":cancel()
  }
  switch name{
  case "valid","concurrent","tampered record","record symlink","hard link","record mode","extra entry":
   if name=="concurrent"{
    other:=b;other.Stage="p00-job-stage.Def67890"
    var wg sync.WaitGroup
    winners:=make(chan NativeJobBinding,2)
    for _,candidate:=range []NativeJobBinding{b,other}{
     wg.Add(1);go func(candidate NativeJobBinding){defer wg.Done();if reserve(candidate,owner)==nil{winners<-candidate}}(candidate)
    }
    wg.Wait();close(winners)
    if len(winners)!=1{t.Fatal("not exactly one initialization intent")}
    binding=<-winners
   }else if reserve(binding,o)!=nil{t.Fatal("reservation failed")}
   if observe(binding,o)!=nativeJITInitializationReserved{t.Fatal("intent unverified")}
   want,err:=encodeNativeJITInitialization(binding,o);if err!=nil{t.Fatal("intent encoding")}
   got,err:=os.ReadFile(record);if err!=nil||!bytes.Equal(got,want){t.Fatal("intent mismatch")}
   other:=binding;other.RunnerID++
   if observe(other,o)!=nativeJITInitializationUnverified||reserve(other,o)==nil||reserve(binding,o)==nil||
    reserve(binding,nativeRuntimeOwner{503,20})==nil{t.Fatal("replay or identity substitution accepted")}
   got,err=os.ReadFile(record);if err!=nil||!bytes.Equal(got,want){t.Fatal("intent overwritten")}
   switch name{
   case "tampered record":if os.WriteFile(record,[]byte("{}"),0600)!=nil{t.Fatal("fixture")}
   case "record symlink":
    target:=filepath.Join(parent,"target")
    if os.Rename(record,target)!=nil||os.Symlink(target,record)!=nil{t.Fatal("fixture")}
   case "hard link":if os.Link(record,filepath.Join(parent,"alias"))!=nil{t.Fatal("fixture")}
   case "record mode":if os.Chmod(record,0644)!=nil{t.Fatal("fixture")}
   case "extra entry":if os.WriteFile(filepath.Join(slot,"extra"),nil,0600)!=nil{t.Fatal("fixture")}
   }
   if name!="valid"&&name!="concurrent"{
    if observe(binding,o)!=nativeJITInitializationUnverified||reserve(binding,o)==nil{t.Fatal("unsafe intent accepted")}
   }
  default:
   if reserve(binding,o)==nil||observe(binding,o)!=nativeJITInitializationUnverified{t.Fatal("unsafe reservation accepted")}
   switch name{
   case "partial":
    entries,err:=os.ReadDir(slot);if err!=nil||len(entries)!=0{t.Fatal("partial changed")}
   case "slot symlink":
    target,err:=os.Readlink(slot);if err!=nil||target!="missing"{t.Fatal("symlink changed")}
   default:
    if _,err:=os.Lstat(slot);!os.IsNotExist(err){t.Fatal("unexpected slot creation")}
   }
  }
 })}
}
