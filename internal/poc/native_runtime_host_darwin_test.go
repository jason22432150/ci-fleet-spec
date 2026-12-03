//go:build darwin

package poc

import (
 "context"
 "os"
 "path/filepath"
 "testing"
)

func TestNativeRuntimeEmptyDirectory(t *testing.T){
 for _,name:=range []string{"empty","file","directory","symlink entry","symlink root","missing","wrong mode","wrong owner","cancelled"}{t.Run(name,func(t *testing.T){
  base,err:=filepath.EvalSymlinks(t.TempDir());if err!=nil{t.Fatal(err)}
  root:=filepath.Join(base,"runtime")
  if name!="missing"{
   if os.Mkdir(root,0755)!=nil || os.Chmod(root,0755)!=nil{t.Fatal("fixture")}
  }
  uid:=os.Geteuid()
  ctx,cancel:=context.WithCancel(context.Background());defer cancel()
  switch name{
  case "file":if os.WriteFile(filepath.Join(root,"file"),nil,0600)!=nil{t.Fatal("fixture")}
  case "directory":if os.Mkdir(filepath.Join(root,"dir"),0700)!=nil{t.Fatal("fixture")}
  case "symlink entry":if os.Symlink("missing",filepath.Join(root,"link"))!=nil{t.Fatal("fixture")}
  case "symlink root":
   if os.Rename(root,root+".old")!=nil || os.Symlink("runtime.old",root)!=nil{t.Fatal("fixture")}
  case "wrong mode":if os.Chmod(root,0775)!=nil{t.Fatal("fixture")}
  case "wrong owner":uid++
  case "cancelled":cancel()
  }
  if nativeRuntimeEmptyDirectory(ctx,root,uid)!=(name=="empty"){t.Fatal("empty observation mismatch")}
 })}
}

func TestNativeRuntimeHostObservationGuard(t *testing.T){
 if v,err:=ObserveNativeRuntimeHost(context.Background(),0,0);err==nil || v.LiveLaunchEnabled || v.RuntimeAncestorPolicyVerified || v.UIDSnapshot!=nil{t.Fatal("invalid host observation accepted")}
}
