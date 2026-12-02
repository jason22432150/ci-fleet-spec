//go:build darwin || linux

package poc

import (
 "context"
 "os"
 "path/filepath"
 "testing"
 "strings"
)

func TestNativeRunnerLinkTree(t *testing.T){
 if os.Geteuid()==0{t.Skip("nonroot fixture")}
 m,err:=linkManifestFixture(t,map[string]string{"bin/alias":"../lib/data","bin/diralias":"../other"},"")
 if err!=nil{t.Fatal(err)}
 for _,name:=range []string{"valid","changed target text","external link","missing link","regular replacement","changed target content","extra link"}{t.Run(name,func(t *testing.T){
  root,err:=filepath.EvalSymlinks(t.TempDir());if err!=nil{t.Fatal(err)}
  if os.Chmod(root,0700)!=nil{t.Fatal("fixture")}
  for _,d:=range []string{"bin","lib","other"}{if os.Mkdir(filepath.Join(root,d),0700)!=nil{t.Fatal("fixture")}}
  for _,f:=range []string{listenerArchivePath,"lib/data","other/data"}{if os.WriteFile(filepath.Join(root,f),[]byte("data"),0700)!=nil{t.Fatal("fixture")}}
  link:=filepath.Join(root,"bin","alias")
  target:="../lib/data"
  switch name{
  case "changed target text":target="../lib/./data"
  case "external link":target="/etc/passwd"
  }
  if name=="regular replacement"{if os.WriteFile(link,[]byte("data"),0700)!=nil{t.Fatal("fixture")}}else if name!="missing link"{if os.Symlink(target,link)!=nil{t.Fatal("fixture")}}
  if os.Symlink("../other",filepath.Join(root,"bin","diralias"))!=nil{t.Fatal("fixture")}
  if name=="changed target content"{if os.WriteFile(filepath.Join(root,"lib","data"),[]byte("xxxx"),0700)!=nil{t.Fatal("fixture")}}
  if name=="extra link"{if os.Symlink("alias",filepath.Join(root,"bin","extra"))!=nil{t.Fatal("fixture")}}
  err=VerifyNativeRunnerTree(context.Background(),m,root,os.Geteuid())
  if (err==nil)!=(name=="valid"){t.Fatal("tree link decision")}
  reasons:=map[string]string{"changed target text":"symbolic link text mismatch","external link":"symbolic link text mismatch","missing link":"missing manifest entry","regular replacement":"expected symbolic link","changed target content":"file content mismatch","extra link":"unexpected extra entry"}
  if name!="valid" && (!strings.Contains(err.Error(),reasons[name]) || strings.Contains(err.Error(),root) || strings.Contains(err.Error(),"/etc/passwd")){t.Fatal("unexpected link diagnostic",err)}
 })}
}
