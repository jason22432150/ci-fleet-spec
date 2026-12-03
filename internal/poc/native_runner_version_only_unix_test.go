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

func TestNativeVersionOnlyLayout(t *testing.T){
 raw:=listenerFixtureArchive(t,[]listenerTarFixture{
  {listenerArchivePath,tar.TypeReg,"listener",0755},
  {"other",tar.TypeReg,"data",0644},
  {"alias",tar.TypeSymlink,"",0755},
 })
 sum:=sha256.Sum256(raw)
 pin:=RunnerPackage{Size:int64(len(raw)),SHA256:hex.EncodeToString(sum[:])}
 m,err:=deriveRunnerManifest(bytes.NewReader(raw),pin);if err!=nil{t.Fatal(err)}
 for _,name:=range []string{"valid","runner config","credential config","rsa config","migrated config","missing work","missing diag","nonempty work","nonempty diag","wrong owner","payload changed","extra entry","config symlink","case alias"}{t.Run(name,func(t *testing.T){
  parent,err:=filepath.EvalSymlinks(t.TempDir());if err!=nil{t.Fatal(err)}
  if os.Chmod(parent,0700)!=nil{t.Fatal("fixture")}
  root:=filepath.Join(parent,"version")
  t.Cleanup(func(){_ = os.Chmod(root,0700);_ = os.Chmod(filepath.Join(root,"bin"),0700)})
  ctx:=context.Background()
  owner:=nativeRuntimeOwner{os.Geteuid(),os.Getegid()}
  got,err:=materializeNativeVersionOnly(ctx,parent,"version",bytes.NewReader(raw),pin,os.Geteuid(),owner)
  if err!=nil || got.Entries!=m.EntryCount() || got.ListenerSHA!=m.ListenerDigest(){t.Fatal("version candidate",err)}
  for _,n:=range []string{".runner",".credentials",".credentials_rsaparams",".runner_migrated",".credentials_migrated"}{
   if _,err:=os.Lstat(filepath.Join(root,n));!os.IsNotExist(err){t.Fatal("config present")}
  }
  if verifyRunnerTreeLayout(ctx,m,root,os.Geteuid(),true,&owner)==nil{t.Fatal("version accepted as JIT")}
  if verifyRunnerTree(ctx,m,root,os.Geteuid(),true)==nil{t.Fatal("version accepted as sealed-only")}
  if _,err:=materializeNativeVersionOnly(ctx,parent,"version",bytes.NewReader(raw),pin,os.Geteuid(),owner);err==nil{t.Fatal("replay accepted")}
  switch name{
  case "runner config","credential config","rsa config","migrated config","case alias":
   n:=map[string]string{"runner config":".runner","credential config":".credentials","rsa config":".credentials_rsaparams","migrated config":".runner_migrated","case alias":".RUNNER"}[name]
   if os.WriteFile(filepath.Join(root,n),nil,0600)!=nil{t.Fatal("fixture")}
  case "missing work":if os.Remove(filepath.Join(root,"_work"))!=nil{t.Fatal("fixture")}
  case "missing diag":if os.Remove(filepath.Join(root,"_diag"))!=nil{t.Fatal("fixture")}
  case "nonempty work":if os.WriteFile(filepath.Join(root,"_work","extra"),[]byte("x"),0600)!=nil{t.Fatal("fixture")}
  case "nonempty diag":if os.WriteFile(filepath.Join(root,"_diag","extra"),[]byte("x"),0600)!=nil{t.Fatal("fixture")}
  case "wrong owner":owner.uid++
  case "payload changed":p:=filepath.Join(root,"other");if os.Chmod(p,0644)!=nil||os.WriteFile(p,[]byte("xxxx"),0644)!=nil||os.Chmod(p,0444)!=nil{t.Fatal("fixture")}
  case "extra entry":if os.WriteFile(filepath.Join(root,"unexpected"),nil,0600)!=nil{t.Fatal("fixture")}
  case "config symlink":if os.Symlink("other",filepath.Join(root,".credentials"))!=nil{t.Fatal("fixture")}
  }
  if (verifyNativeVersionOnlyTree(ctx,m,root,os.Geteuid(),owner,false)==nil)!=(name=="valid"){t.Fatal("unexpected version verification")}
 })}
 // Reverse direction: the original JIT candidate must remain valid
 // under its own policy and be refused by the version-only verifier.
 parent,err:=filepath.EvalSymlinks(t.TempDir());if err!=nil{t.Fatal(err)}
 if os.Chmod(parent,0700)!=nil{t.Fatal("fixture")}
 root:=filepath.Join(parent,"jit")
 t.Cleanup(func(){_ = os.Chmod(root,0700);_ = os.Chmod(filepath.Join(root,"bin"),0700)})
 owner:=nativeRuntimeOwner{os.Geteuid(),os.Getegid()}
 ctx:=context.Background()
 if _,err:=materializeSealedRunnerLayout(ctx,parent,"jit",bytes.NewReader(raw),pin,os.Geteuid(),&owner);err!=nil{t.Fatal(err)}
 if verifyRunnerTreeLayout(ctx,m,root,os.Geteuid(),true,&owner)!=nil||verifyNativeVersionOnlyTree(ctx,m,root,os.Geteuid(),owner,false)==nil{t.Fatal("layout separation failed")}
}
