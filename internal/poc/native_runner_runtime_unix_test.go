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

func TestNativeRuntimeCandidate(t *testing.T){
 raw:=listenerFixtureArchive(t,[]listenerTarFixture{
  {listenerArchivePath,tar.TypeReg,"listener",0755},
  {"other",tar.TypeReg,"data",0644},
  {"alias",tar.TypeSymlink,"",0755},
 })
 sum:=sha256.Sum256(raw)
 pin:=RunnerPackage{Size:int64(len(raw)),SHA256:hex.EncodeToString(sum[:])}
 m,err:=deriveRunnerManifest(bytes.NewReader(raw),pin);if err!=nil{t.Fatal(err)}
 for _,name:=range []string{"valid","missing config","nonempty config","linked config","wrong mode","nonempty work","extra root","payload changed","wrong owner"}{t.Run(name,func(t *testing.T){
  parent,err:=filepath.EvalSymlinks(t.TempDir());if err!=nil{t.Fatal(err)}
  if os.Chmod(parent,0700)!=nil{t.Fatal("fixture")}
  slot:=filepath.Join(parent,"runtime")
  t.Cleanup(func(){_ = os.Chmod(slot,0700);_ = os.Chmod(filepath.Join(slot,"bin"),0700)})
  ctx:=context.Background()
  owner:=nativeRuntimeOwner{os.Geteuid(),os.Getegid()}
  got,err:=materializeSealedRunnerLayout(ctx,parent,"runtime",bytes.NewReader(raw),pin,os.Geteuid(),&owner)
  if err!=nil || got.Entries!=m.EntryCount() || got.ListenerSHA!=m.ListenerDigest(){t.Fatal("candidate creation",err)}
  if verifyRunnerTree(ctx,m,slot,os.Geteuid(),true)==nil{t.Fatal("runtime accepted as sealed-only tree")}
  if _,err:=materializeSealedRunnerLayout(ctx,parent,"runtime",bytes.NewReader(raw),pin,os.Geteuid(),&owner);err==nil{t.Fatal("replay accepted")}
  config:=filepath.Join(slot,".runner")
  switch name{
  case "missing config":if os.Remove(config)!=nil{t.Fatal("fixture")}
  case "nonempty config":if os.WriteFile(config,[]byte("fixture"),0600)!=nil{t.Fatal("fixture")}
  case "linked config":if os.Link(config,filepath.Join(slot,".credentials.link"))!=nil{t.Fatal("fixture")}
  case "wrong mode":if os.Chmod(config,0644)!=nil{t.Fatal("fixture")}
  case "nonempty work":if os.WriteFile(filepath.Join(slot,"_work","extra"),[]byte("x"),0600)!=nil{t.Fatal("fixture")}
  case "extra root":if os.WriteFile(filepath.Join(slot,"unexpected"),nil,0600)!=nil{t.Fatal("fixture")}
  case "payload changed":p:=filepath.Join(slot,"other");if os.Chmod(p,0644)!=nil || os.WriteFile(p,[]byte("xxxx"),0644)!=nil || os.Chmod(p,0444)!=nil{t.Fatal("fixture")}
  case "wrong owner":owner.uid++
  }
  if (verifyRunnerTreeLayout(ctx,m,slot,os.Geteuid(),true,&owner)==nil)!=(name=="valid"){t.Fatal("unexpected candidate verification")}
 })}
}
func TestNativeRuntimeCandidateHostGuard(t *testing.T){
 for _,identity:=range []nativeRuntimeOwner{{0,20},{502,0},{502,80},{-1,20},{502,20}}{
  if _,err:=PrepareNativeRuntimeCandidate(context.Background(),"invalid",nil,identity.uid,identity.gid);err==nil{t.Fatal("invalid candidate invocation")}
 }
}
