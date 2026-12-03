//go:build darwin

package poc

import (
 "context"
 "os"
 "path/filepath"
 "testing"
)

func TestNativeRuntimeDiagnosticMetadata(t *testing.T){
 for _,name:=range []string{"valid","missing","empty","wrong file mode","wrong parent mode","wrong owner","hardlink","symlink","directory"}{t.Run(name,func(t *testing.T){
  base,err:=filepath.EvalSymlinks(t.TempDir());if err!=nil{t.Fatal(err)}
  dir:=filepath.Join(base,"diagnostics-v1")
  if os.Mkdir(dir,0700)!=nil || os.Chmod(dir,0700)!=nil{t.Fatal("fixture")}
  path:=filepath.Join(dir,"p00-runtime-inspect")
  if name!="missing"{
   if os.WriteFile(path,[]byte("synthetic never executed"),0700)!=nil || os.Chmod(path,0700)!=nil{t.Fatal("fixture")}
  }
  uid:=os.Geteuid()
  switch name{
  case "empty":if os.Truncate(path,0)!=nil{t.Fatal("fixture")}
  case "wrong file mode":if os.Chmod(path,0755)!=nil{t.Fatal("fixture")}
  case "wrong parent mode":if os.Chmod(dir,0755)!=nil{t.Fatal("fixture")}
  case "wrong owner":uid++
  case "hardlink":if os.Link(path,filepath.Join(dir,"link"))!=nil{t.Fatal("fixture")}
  case "symlink":if os.Rename(path,path+".old")!=nil || os.Symlink(filepath.Base(path)+".old",path)!=nil{t.Fatal("fixture")}
  case "directory":if os.Remove(path)!=nil || os.Mkdir(path,0700)!=nil{t.Fatal("fixture")}
  }
  if nativeRuntimeDiagnosticMetadata(path,uid)!=(name=="valid"){t.Fatal("diagnostic metadata decision")}
 })}
}

func TestNativeRuntimeDiagnosticHostGuard(t *testing.T){
 ctx,cancel:=context.WithCancel(context.Background());cancel()
 if v,err:=ObserveNativeRuntimeDiagnostic(ctx);err==nil || v.LiveLaunchEnabled || v.RunnerIdentityVerified || v.UIDSnapshot!=nil{t.Fatal("invalid diagnostic accepted")}
 // An ordinary test binary must never become the installed diagnostic.
 if v,err:=ObserveNativeRuntimeDiagnostic(context.Background());err==nil || v.LiveLaunchEnabled{t.Fatal("uninstalled diagnostic accepted")}
}
