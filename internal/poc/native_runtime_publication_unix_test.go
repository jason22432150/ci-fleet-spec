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

func TestNativeRuntimePublicationReservation(t *testing.T){
 const a="p00-job-stage.Abc12345"
 const b="p00-job-stage.Def67890"
 digest:=strings.Repeat("a",64)
 owner:=nativeRuntimeOwner{502,20}
 for _,name:=range []string{"valid","incomplete slot","symlink slot","wrong parent mode","invalid stage","invalid digest","root uid","admin gid","cancelled","concurrent"}{t.Run(name,func(t *testing.T){
  parent,err:=filepath.EvalSymlinks(t.TempDir());if err!=nil{t.Fatal(err)}
  if os.Chmod(parent,0700)!=nil{t.Fatal("fixture")}
  slot:=filepath.Join(parent,nativeRuntimePublicationSlot)
  ctx,cancel:=context.WithCancel(context.Background());defer cancel()
  stage,hash,o:=a,digest,owner
  switch name{
  case "incomplete slot":if os.Mkdir(slot,0700)!=nil{t.Fatal("fixture")}
  case "symlink slot":if os.Symlink("missing",slot)!=nil{t.Fatal("fixture")}
  case "wrong parent mode":if os.Chmod(parent,0755)!=nil{t.Fatal("fixture")}
  case "invalid stage":stage="../outside"
  case "invalid digest":hash="invalid"
  case "root uid":o.uid=0
  case "admin gid":o.gid=80
  case "cancelled":cancel()
  }
  reserve:=func(s string)error{return reserveNativeRuntimePublication(ctx,parent,s,hash,o,os.Geteuid())}
  if name=="concurrent"{
   var wg sync.WaitGroup
   results:=make(chan string,2)
   for _,s:=range []string{a,b}{
    wg.Add(1)
    go func(s string){defer wg.Done();if reserve(s)==nil{results<-s}}(s)
   }
   wg.Wait();close(results)
   if len(results)!=1{t.Fatal("not exactly one publication")}
   stage=<-results
  }else{
   err=reserve(stage)
   if (err==nil)!=(name=="valid"){t.Fatal("unexpected reservation decision")}
  }
  switch name{
  case "valid","concurrent":
   want,err:=encodeNativeRuntimePublication(stage,digest,owner);if err!=nil{t.Fatal(err)}
   path:=filepath.Join(slot,"reservation.json")
   data,err:=os.ReadFile(path);if err!=nil || !bytes.Equal(data,want){t.Fatal("reservation mismatch")}
   info,err:=os.Lstat(path);if err!=nil || info.Mode()!=0600{t.Fatal("record mode")}
   if reserve(a)==nil || reserve(b)==nil{t.Fatal("replay or second stage accepted")}
   // A different account does not bypass the global one-shot fence.
   if reserveNativeRuntimePublication(ctx,parent,b,digest,nativeRuntimeOwner{503,20},os.Geteuid())==nil{t.Fatal("different UID bypass")}
   data,err=os.ReadFile(path);if err!=nil || !bytes.Equal(data,want){t.Fatal("reservation overwritten")}
  case "incomplete slot":
   entries,err:=os.ReadDir(slot);if err!=nil || len(entries)!=0{t.Fatal("incomplete slot changed")}
  case "symlink slot":
   value,err:=os.Readlink(slot);if err!=nil || value!="missing"{t.Fatal("symlink slot changed")}
  default:
   if _,err:=os.Lstat(slot);!os.IsNotExist(err){t.Fatal("unexpected reservation")}
  }
 })}
}
