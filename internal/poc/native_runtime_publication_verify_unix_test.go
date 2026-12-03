//go:build darwin || linux

package poc

import (
 "context"
 "os"
 "path/filepath"
 "strings"
 "testing"
)

func TestNativeRuntimePublicationVerification(t *testing.T){
 const stage="p00-job-stage.Abc12345"
 digest:=strings.Repeat("a",64)
 owner:=nativeRuntimeOwner{502,20}
 for _,name:=range []string{"valid","missing","incomplete","wrong stage","wrong digest","wrong uid","wrong gid","changed record","wrong mode","hardlink","symlink","extra record","cancelled"}{t.Run(name,func(t *testing.T){
  parent,err:=filepath.EvalSymlinks(t.TempDir());if err!=nil{t.Fatal(err)}
  if os.Chmod(parent,0700)!=nil{t.Fatal("fixture")}
  ctx,cancel:=context.WithCancel(context.Background());defer cancel()
  slot:=filepath.Join(parent,nativeRuntimePublicationSlot)
  path:=filepath.Join(slot,"reservation.json")
  if name=="incomplete"{if os.Mkdir(slot,0700)!=nil{t.Fatal("fixture")}}else if name!="missing"{
   if reserveNativeRuntimePublication(ctx,parent,stage,digest,owner,os.Geteuid())!=nil{t.Fatal("fixture reservation")}
  }
  s,h,o:=stage,digest,owner
  switch name{
  case "wrong stage":s="p00-job-stage.Def67890"
  case "wrong digest":h=strings.Repeat("b",64)
  case "wrong uid":o.uid++
  case "wrong gid":o.gid++
  case "changed record":
   data,err:=encodeNativeRuntimePublication("p00-job-stage.Def67890",digest,owner)
   if err!=nil || os.WriteFile(path,data,0600)!=nil{t.Fatal("fixture")}
  case "wrong mode":if os.Chmod(path,0644)!=nil{t.Fatal("fixture")}
  case "hardlink":if os.Link(path,filepath.Join(parent,"link"))!=nil{t.Fatal("fixture")}
  case "symlink":if os.Rename(path,path+".old")!=nil || os.Symlink("reservation.json.old",path)!=nil{t.Fatal("fixture")}
  case "extra record":if os.WriteFile(filepath.Join(slot,"extra"),nil,0600)!=nil{t.Fatal("fixture")}
  case "cancelled":cancel()
  }
  err=verifyNativeRuntimePublication(ctx,parent,s,h,o,os.Geteuid())
  if (err==nil)!=(name=="valid"){t.Fatal("unexpected publication verification")}
 })}
}
