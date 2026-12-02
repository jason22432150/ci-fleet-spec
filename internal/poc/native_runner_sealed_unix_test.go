//go:build darwin || linux

package poc

import (
 "archive/tar"
 "bytes"
 "context"
 "crypto/sha256"
 "encoding/hex"
 "os"
 "path/filepath"
 "testing"
)
func TestNativeSealedPayload(t *testing.T){
 raw:=listenerFixtureArchive(t,[]listenerTarFixture{
  {listenerArchivePath,tar.TypeReg,"listener",0755},
  {"other",tar.TypeReg,"data",0644},
  {"alias",tar.TypeSymlink,"",0755},
 })
 sum:=sha256.Sum256(raw)
 pin:=RunnerPackage{Size:int64(len(raw)),SHA256:hex.EncodeToString(sum[:])}
 m,err:=deriveRunnerManifest(bytes.NewReader(raw),pin);if err!=nil{t.Fatal(err)}
 for _,name:=range []string{"valid","wrong pin","wrong size","existing","symlink slot","cancelled","unsafe parent","changed mode","changed content","extra diag","changed link"}{t.Run(name,func(t *testing.T){
  parent,err:=filepath.EvalSymlinks(t.TempDir());if err!=nil{t.Fatal(err)}
  if os.Chmod(parent,0700)!=nil{t.Fatal("fixture")}
  slot:=filepath.Join(parent,"payload")
  // Restore write access only in our own synthetic fixture for TempDir cleanup.
  t.Cleanup(func(){if info,err:=os.Lstat(slot);err==nil && info.IsDir(){_ = os.Chmod(slot,0700);_ = os.Chmod(filepath.Join(slot,"bin"),0700)}})
  p:=pin
  ctx,cancel:=context.WithCancel(context.Background());defer cancel()
  switch name{
  case "wrong pin":p.SHA256=hex.EncodeToString(make([]byte,32))
  case "wrong size":p.Size++
  case "existing":if os.Mkdir(slot,0700)!=nil{t.Fatal("fixture")}
  case "symlink slot":if os.Symlink("missing",slot)!=nil{t.Fatal("fixture")}
  case "cancelled":cancel()
  case "unsafe parent":if os.Chmod(parent,0755)!=nil{t.Fatal("fixture")}
  }
  got,err:=materializeSealedRunner(ctx,parent,"payload",bytes.NewReader(raw),p,os.Geteuid())
  want:=name=="valid" || name=="changed mode" || name=="changed content" || name=="extra diag" || name=="changed link"
  if (err==nil)!=want{t.Fatal("sealed payload decision",err)}
  if !want{
   if name=="symlink slot"{v,err:=os.Readlink(slot);if err!=nil || v!="missing"{t.Fatal("slot changed")}}
   if name!="existing" && name!="symlink slot"{if _,err:=os.Lstat(slot);!os.IsNotExist(err){t.Fatal("unexpected reservation")}}
   return
  }
  if got.Entries!=m.EntryCount() || got.ListenerSHA!=m.ListenerDigest(){t.Fatal("sealed evidence")}
  if _,err:=materializeSealedRunner(ctx,parent,"payload",bytes.NewReader(raw),p,os.Geteuid());err==nil{t.Fatal("replay")}
  if name=="valid"{return}
  switch name{
  case "changed mode":if os.Chmod(filepath.Join(slot,"other"),0644)!=nil{t.Fatal("fixture")}
  case "changed content":
   if os.Chmod(filepath.Join(slot,"other"),0644)!=nil || os.WriteFile(filepath.Join(slot,"other"),[]byte("xxxx"),0644)!=nil || os.Chmod(filepath.Join(slot,"other"),0444)!=nil{t.Fatal("fixture")}
  case "extra diag":
   if os.Chmod(slot,0700)!=nil || os.Mkdir(filepath.Join(slot,"_diag"),0700)!=nil || os.Chmod(slot,0555)!=nil{t.Fatal("fixture")}
  case "changed link":
   if os.Chmod(slot,0700)!=nil || os.Remove(filepath.Join(slot,"alias"))!=nil || os.Symlink("bin/Runner.Listener",filepath.Join(slot,"alias"))!=nil || os.Chmod(slot,0555)!=nil{t.Fatal("fixture")}
  }
  if verifyRunnerTree(ctx,m,slot,os.Geteuid(),true)==nil{t.Fatal("changed sealed payload accepted")}
 })}
}
func TestNativeSealedPayloadHostGuard(t *testing.T){
 if _,err:=PrepareNativeSealedPayload(context.Background(),"invalid",nil);err==nil{t.Fatal("invalid host invocation")}
}

func TestNativeSealedRuntimeNamespace(t *testing.T){
 if nativeRuntimeNamespaceClear(nil) || nativeRuntimeNamespaceClear(&RunnerTreeManifest{}){t.Fatal("empty manifest")}
 for _,name:=range []string{"_diag","_work/x",".runner",".RUNNER",".runner_migrated",".credentials",".credentials_migrated",".credentials_rsaparams",".service",".credential_store.keychain",".credential_store",".certificates",".options",".setup_info",".env",".path","UPDATE.FINISHED"}{
  t.Run(name,func(t *testing.T){
   m:=&RunnerTreeManifest{entries:map[string]runnerTreeEntry{listenerArchivePath:{},name:{}}}
   if nativeRuntimeNamespaceClear(m){t.Fatal("runtime namespace collision")}
  })
 }
 m:=&RunnerTreeManifest{entries:map[string]runnerTreeEntry{listenerArchivePath:{}, "bin/_diag":{}, "externals/.runner":{}, "run.sh":{}}}
 if !nativeRuntimeNamespaceClear(m){t.Fatal("nested payload names rejected")}
}
func TestNativeSealedRuntimeCollisionBeforeReservation(t *testing.T){
 for _,name:=range []string{".runner","_WORK/child","_diag/child"}{
  t.Run(name,func(t *testing.T){
   raw:=listenerFixtureArchive(t,[]listenerTarFixture{
    {listenerArchivePath,tar.TypeReg,"listener",0755},
    {name,tar.TypeReg,"collision",0644},
   })
   sum:=sha256.Sum256(raw)
   pin:=RunnerPackage{Size:int64(len(raw)),SHA256:hex.EncodeToString(sum[:])}
   if _,err:=deriveRunnerManifest(bytes.NewReader(raw),pin);err!=nil{t.Fatal("fixture manifest",err)}
   parent,err:=filepath.EvalSymlinks(t.TempDir());if err!=nil{t.Fatal(err)}
   if err:=os.Chmod(parent,0700);err!=nil{t.Fatal(err)}
   if _,err:=materializeSealedRunner(context.Background(),parent,"payload",bytes.NewReader(raw),pin,os.Geteuid());err==nil{t.Fatal("runtime collision accepted")}
   if _,err:=os.Lstat(filepath.Join(parent,"payload"));!os.IsNotExist(err){t.Fatal("unexpected reservation")}
  })
 }
}
