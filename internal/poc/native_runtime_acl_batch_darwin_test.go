//go:build darwin

package poc

import (
 "context"
 "fmt"
 "io"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "testing"
 "time"
)

func TestNativeEmptyACLBatchContract(t *testing.T){
 a,b:="/private/tmp/a","/private/tmp/b space"
 first:="-r--r--r--  1 0 0 1 Dec 3 00:00 "+a+"\n"
 second:="dr-xr-xr-x@ 2 0 0 64 Dec 3 00:00 "+b+"\n"
 ace:=" 0: user:daemon allow read\n"
 for _,tc:=range []struct{name,raw string;paths []string;valid bool}{
  {"valid",first+second,[]string{a,b},true},
  {"reordered",second+first,[]string{a,b},true},
  {"missing",first,[]string{a,b},false},
  {"duplicate",first+first,[]string{a,b},false},
  {"extra",first+second+first,[]string{a,b},false},
  {"wrong path",first+strings.Replace(second,b,b+"x",1),[]string{a,b},false},
  {"ACL marker",strings.Replace(first,"--  ","--+ ",1)+second,[]string{a,b},false},
  {"ACE with xattr",first+second+ace,[]string{a,b},false},
  {"ACE replaces header",first+ace,[]string{a,b},false},
  {"symlink header","l"+first[1:]+second,[]string{a,b},false},
  {"truncated",strings.TrimSuffix(first+second,"\n"),[]string{a,b},false},
  {"duplicate input",first+second,[]string{a,a},false},
  {"relative",first,[]string{"a"},false},
  {"noncanonical",first,[]string{"/private/tmp/../a"},false},
  {"control character",first,[]string{a+"\n"},false},
  {"empty","",nil,false},
  {"oversize",strings.Repeat("x",nativeACLBatchOutputLimit+1),[]string{a},false},
 }{t.Run(tc.name,func(t *testing.T){if nativeEmptyACLBatchMatches(tc.raw,tc.paths)!=tc.valid{t.Fatal("ACL batch contract mismatch")}})}
}
func TestNativeEmptyACLBatchFilesystem(t *testing.T){
 root,err:=filepath.EvalSymlinks(t.TempDir());if err!=nil{t.Fatal(err)}
 ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second);defer cancel()
 // More than two batches; names include spaces and a leading dot.
 m:=&RunnerTreeManifest{entries:map[string]runnerTreeEntry{}}
 for i:=0;i<137;i++{
  name:=fmt.Sprintf(".fixture %03d",i)
  if os.WriteFile(filepath.Join(root,name),[]byte("synthetic"),0600)!=nil{t.Fatal("fixture")}
  m.entries[name]=runnerTreeEntry{}
 }
 if os.Mkdir(filepath.Join(root,"sub directory"),0700)!=nil{t.Fatal("fixture")}
 m.entries["sub directory"]=runnerTreeEntry{dir:true}
 if os.Symlink(".fixture 000",filepath.Join(root,"alias"))!=nil{t.Fatal("fixture")}
 m.entries["alias"]=runnerTreeEntry{link:".fixture 000"}
 if !inspectNativePayloadEmptyACL(ctx,m,root){t.Fatal("valid multi-batch observation failed")}
 if inspectNativeEmptyACLBatch(ctx,[]string{filepath.Join(root,"alias")}){t.Fatal("symlink accepted")}
 if inspectNativeEmptyACLBatch(ctx,[]string{filepath.Join(root,"missing")}){t.Fatal("missing path accepted")}
 // Add an ACE to an owned synthetic file in the final batch only.
 path:=filepath.Join(root,".fixture 136")
 cmd:=exec.CommandContext(ctx,"/bin/chmod","+a","user:daemon allow read",path)
 cmd.Dir="/";cmd.Env=[]string{"PATH=/usr/bin:/bin","LC_ALL=C"}
 cmd.Stdout,cmd.Stderr=io.Discard,io.Discard
 if cmd.Run()!=nil{t.Fatal("synthetic ACL creation failed")}
 if inspectNativePayloadEmptyACL(ctx,m,root){t.Fatal("late batch ACL accepted")}
 t.Log("native_acl_multi_batch_verified=true; inspected_nonlinks=138; batch_size=64")
}
