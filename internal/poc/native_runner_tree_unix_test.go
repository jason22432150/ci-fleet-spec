//go:build darwin || linux

package poc

import (
 "archive/tar"
 "context"
 "os"
 "path/filepath"
 "testing"
 "strings"
)
func TestNativeRunnerTree(t *testing.T){
 if os.Geteuid()==0{t.Skip("nonroot fixture")}
 m,err:=manifestFixture(t,[]listenerTarFixture{{listenerArchivePath,tar.TypeReg,"listener",0755},{"bin/library",tar.TypeReg,"lib",0644}})
 if err!=nil{t.Fatal(err)}
 for _,name:=range []string{"valid","changed library","missing","extra","symlink","hardlink","wrong mode","wrong owner","extra directory","cancelled","generated diag","wrong root mode","wrong executable"}{t.Run(name,func(t *testing.T){
  root:=t.TempDir();root,err:=filepath.EvalSymlinks(root);if err!=nil{t.Fatal(err)}
  if os.Chmod(root,0700)!=nil || os.Mkdir(filepath.Join(root,"bin"),0700)!=nil{t.Fatal("fixture")}
  listener:=filepath.Join(root,"bin","Runner.Listener");lib:=filepath.Join(root,"bin","library")
  if os.WriteFile(listener,[]byte("listener"),0700)!=nil || os.WriteFile(lib,[]byte("lib"),0600)!=nil{t.Fatal("fixture")}
  uid:=os.Geteuid()
  ctx,cancel:=context.WithCancel(context.Background());defer cancel()
  switch name{
  case "changed library":if os.WriteFile(lib,[]byte("bad"),0600)!=nil{t.Fatal("fixture")}
  case "missing":if os.Remove(lib)!=nil{t.Fatal("fixture")}
  case "extra":if os.WriteFile(filepath.Join(root,"extra"),[]byte("extra"),0600)!=nil{t.Fatal("fixture")}
  case "symlink":if os.Remove(lib)!=nil || os.Symlink(listener,lib)!=nil{t.Fatal("fixture")}
  case "hardlink":if os.Link(lib,filepath.Join(root,"alias"))!=nil{t.Fatal("fixture")}
  case "wrong mode":if os.Chmod(lib,0666)!=nil{t.Fatal("fixture")}
  case "wrong owner":uid++
  case "extra directory":if os.Mkdir(filepath.Join(root,"extra"),0700)!=nil{t.Fatal("fixture")}
  case "cancelled":cancel()
  case "generated diag":if os.Mkdir(filepath.Join(root,"_diag"),0700)!=nil{t.Fatal("fixture")}
  case "wrong root mode":if os.Chmod(root,0755)!=nil{t.Fatal("fixture")}
  case "wrong executable":if os.Chmod(lib,0700)!=nil{t.Fatal("fixture")}
  }
  err=VerifyNativeRunnerTree(ctx,m,root,uid)
  if (err==nil)!=(name=="valid"){t.Fatal("tree decision")}
  reasons:=map[string]string{
   "changed library":"file content mismatch","missing":"missing manifest entry",
   "extra":"unexpected extra entry","symlink":"expected regular file",
   "hardlink":"unexpected extra entry","wrong mode":"group or world writable",
   "wrong owner":"root owner mismatch","extra directory":"unexpected extra entry",
   "cancelled":"cancelled","generated diag":"unexpected top-level _diag entry",
   "wrong root mode":"root mode is not 0700","wrong executable":"owner execute permission mismatch",
  }
  if name!="valid" && (!strings.Contains(err.Error(),reasons[name]) || strings.Contains(err.Error(),root) ||
   strings.Contains(err.Error(),listenerArchivePath) || strings.Contains(err.Error(),"bin/library")){t.Fatal("unexpected diagnostic",err)}
 })}
}
