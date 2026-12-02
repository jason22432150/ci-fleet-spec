//go:build darwin || linux

package poc

import (
 "archive/tar"
 "context"
 "fmt"
 "os"
 "path/filepath"
 "testing"
 "strings"
)

func TestNativePreparationDiag(t *testing.T){
 if os.Geteuid()==0{t.Skip("nonroot fixture")}
 m,err:=manifestFixture(t,[]listenerTarFixture{{listenerArchivePath,tar.TypeReg,"listener",0755}})
 if err!=nil{t.Fatal(err)}
 for _,name:=range []string{"empty","valid log","multiple logs","unknown name","worker log","invalid date","executable","writable","nested directory","symlink log","hardlink log","oversize","too many","directory symlink","directory file","directory mode","changed package","other extra"}{t.Run(name,func(t *testing.T){
  root,err:=filepath.EvalSymlinks(t.TempDir());if err!=nil{t.Fatal(err)}
  if os.Chmod(root,0700)!=nil || os.Mkdir(filepath.Join(root,"bin"),0700)!=nil{t.Fatal("fixture")}
  listener:=filepath.Join(root,filepath.FromSlash(listenerArchivePath))
  if os.WriteFile(listener,[]byte("listener"),0700)!=nil{t.Fatal("fixture")}
  dir:=filepath.Join(root,nativeDiagName)
  if name=="directory symlink"{
   if os.Symlink("bin",dir)!=nil{t.Fatal("fixture")}
  }else if name=="directory file"{
   if os.WriteFile(dir,[]byte("fixture"),0600)!=nil{t.Fatal("fixture")}
  }else{
   if os.Mkdir(dir,0700)!=nil{t.Fatal("fixture")}
   log:=filepath.Join(dir,"Runner_20261202-010203-utc.log")
   write:=func(p string,mode os.FileMode){t.Helper();if os.WriteFile(p,[]byte("fixture"),mode)!=nil{t.Fatal("fixture")}}
   switch name{
   case "empty":
   case "valid log","multiple logs","changed package","other extra":
    write(log,0600)
    if name=="multiple logs"{write(filepath.Join(dir,"Runner_20261202-010204-utc.log"),0644)}
    if name=="changed package"{write(listener,0700);if os.WriteFile(listener,[]byte("modified"),0700)!=nil{t.Fatal("fixture")}}
    if name=="other extra"{write(filepath.Join(root,"extra"),0600)}
   case "unknown name":write(filepath.Join(dir,"payload"),0600)
   case "worker log":write(filepath.Join(dir,"Worker_20261202-010203-utc.log"),0600)
   case "invalid date":write(filepath.Join(dir,"Runner_20261302-010203-utc.log"),0600)
   case "executable":write(log,0700)
   case "writable":write(log,0600);if os.Chmod(log,0666)!=nil{t.Fatal("fixture")}
   case "nested directory":if os.Mkdir(log,0700)!=nil{t.Fatal("fixture")}
   case "symlink log":if os.Symlink("../bin/Runner.Listener",log)!=nil{t.Fatal("fixture")}
   case "hardlink log":if os.Link(listener,log)!=nil{t.Fatal("fixture")}
   case "oversize":write(log,0600);if os.Truncate(log,nativeDiagMaxBytes+1)!=nil{t.Fatal("fixture")}
   case "too many":for i:=0;i<nativeDiagMaxFiles+1;i++{write(filepath.Join(dir,fmt.Sprintf("Runner_20261202-0102%02d-utc.log",i)),0600)}
   case "directory mode":if os.Chmod(dir,0755)!=nil{t.Fatal("fixture")}
   }
  }
  err=VerifyNativeRunnerTree(context.Background(),m,root,os.Geteuid())
  want:=name=="empty" || name=="valid log" || name=="multiple logs"
  if (err==nil)!=want{t.Fatal("preparation diag decision",err)}
  if err!=nil && strings.Contains(err.Error(),root){t.Fatal("raw path disclosed")}
 })}
}
