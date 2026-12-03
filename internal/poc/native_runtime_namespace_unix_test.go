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

func TestNativePrivateRuntimeNamespace(t *testing.T){
 raw:=listenerFixtureArchive(t,[]listenerTarFixture{{listenerArchivePath,tar.TypeReg,"listener",0755}})
 sum:=sha256.Sum256(raw)
 pin:=RunnerPackage{Size:int64(len(raw)),SHA256:hex.EncodeToString(sum[:])}
 m,err:=deriveRunnerManifest(bytes.NewReader(raw),pin);if err!=nil{t.Fatal(err)}
 const stage="p00-job-stage.Abc12345"
 for _,name:=range []string{"valid","existing","symlink slot","bad archive","wrong mode","invalid stage","cancelled"}{t.Run(name,func(t *testing.T){
  base,err:=filepath.EvalSymlinks(t.TempDir());if err!=nil{t.Fatal(err)}
  parent:=filepath.Join(base,"runtime")
  if os.Mkdir(parent,0755)!=nil || os.Chmod(parent,0755)!=nil{t.Fatal("fixture")}
  slot:=filepath.Join(parent,stage)
  t.Cleanup(func(){_ = os.Chmod(filepath.Join(slot,"job-runner","bin"),0700)})
  ctx,cancel:=context.WithCancel(context.Background());defer cancel()
  s,p:=stage,pin
  switch name{
  case "existing":if os.Mkdir(slot,0700)!=nil{t.Fatal("fixture")}
  case "symlink slot":if os.Symlink("missing",slot)!=nil{t.Fatal("fixture")}
  case "bad archive":p.Size++
  case "wrong mode":if os.Chmod(parent,0777)!=nil{t.Fatal("fixture")}
  case "invalid stage":s="../outside"
  case "cancelled":cancel()
  }
  owner:=nativeRuntimeOwner{os.Geteuid(),os.Getegid()}
  got,err:=reserveNativeRuntimeNamespace(ctx,parent,s,bytes.NewReader(raw),p,os.Geteuid(),owner)
  if (err==nil)!=(name=="valid"){t.Fatal("namespace reservation decision",err)}
  switch name{
  case "valid":
   if got.Entries!=m.EntryCount() || got.ListenerSHA!=m.ListenerDigest(){t.Fatal("namespace evidence")}
   info,err:=os.Lstat(slot);if err!=nil || info.Mode()!=os.ModeDir|0700{t.Fatal("slot not private")}
   if verifyRunnerTreeLayout(ctx,m,filepath.Join(slot,"job-runner"),os.Geteuid(),true,&owner)!=nil{t.Fatal("candidate layout invalid")}
   if _,err:=reserveNativeRuntimeNamespace(ctx,parent,s,bytes.NewReader(raw),p,os.Geteuid(),owner);err==nil{t.Fatal("replay")}
  case "bad archive":
   info,err:=os.Lstat(slot);if err!=nil || info.Mode()!=os.ModeDir|0700{t.Fatal("failed slot not retained")}
   if _,err:=os.Lstat(filepath.Join(slot,"job-runner"));!os.IsNotExist(err){t.Fatal("invalid archive materialized")}
  case "existing":
   e,err:=os.ReadDir(slot);if err!=nil || len(e)!=0{t.Fatal("existing slot changed")}
  case "symlink slot":
   v,err:=os.Readlink(slot);if err!=nil || v!="missing"{t.Fatal("symlink slot changed")}
  default:
   if _,err:=os.Lstat(slot);!os.IsNotExist(err){t.Fatal("unexpected slot")}
  }
 })}
}
