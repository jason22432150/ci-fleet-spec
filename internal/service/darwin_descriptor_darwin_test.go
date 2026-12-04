//go:build darwin && cgo

package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestHostedDarwinDescriptorObservation(t *testing.T){
	if os.Getenv("CI")!="true"||os.Getenv("GITHUB_ACTIONS")!="true"||os.Getuid()==0{
		t.Skip("unprivileged hosted Darwin fixture only")
	}
	for _,name:=range []string{"stable binary","stable directory","replace binary","replace root","change mode","rewrite binary","add ACL","cancel","symlink before open"}{
		t.Run(name,func(t *testing.T){
			ctx,cancel:=context.WithTimeout(context.Background(),15*time.Second)
			defer cancel()
			root,err:=os.MkdirTemp("/private/tmp",fixturePrefix)
			if err!=nil{t.Fatal(err)}
			t.Cleanup(func(){
				for _,p:=range []string{root,root+".saved"}{
					if err:=os.RemoveAll(p);err!=nil{t.Error("fixture cleanup failed")}
				}
			})
			payload:=bytes.Repeat([]byte("synthetic-descriptor-payload"),128)
			binary:=filepath.Join(root,"binary")
			must:=func(err error){t.Helper();if err!=nil{t.Fatal(err)}}
			must(os.WriteFile(binary,payload,0600))
			must(os.Chmod(binary,0555))
			must(os.Mkdir(filepath.Join(root,"state"),0700))
			leaf:="binary"
			var hook func()
			switch name {
			case "stable directory":
				leaf="state"
			case "replace binary":
				hook=func(){must(os.Rename(binary,binary+".saved"));must(os.WriteFile(binary,payload,0555))}
			case "replace root":
				hook=func(){must(os.Rename(root,root+".saved"));must(os.Mkdir(root,0700));must(os.WriteFile(binary,payload,0555))}
			case "change mode":
				hook=func(){must(os.Chmod(binary,0755))}
			case "rewrite binary":
				hook=func(){must(os.Chmod(binary,0755));must(os.WriteFile(binary,bytes.Repeat([]byte("x"),len(payload)),0755));must(os.Chmod(binary,0555))}
			case "add ACL":
				hook=func(){must(exec.CommandContext(ctx,"/bin/chmod","+a","everyone allow read",binary).Run())}
			case "cancel":
				hook=cancel
			case "symlink before open":
				must(os.Rename(binary,binary+".saved"))
				must(os.Symlink(binary+".saved",binary))
			}
			called:=false
			if hook!=nil{original:=hook;hook=func(){called=true;original()}}
			got,err:=observeDarwinDescriptorFixture(ctx,root,leaf,hook)
			if name=="stable binary"||name=="stable directory"{
				if err!=nil||!got.NoACL||!got.StableObservation{t.Fatal("stable descriptor fixture rejected",err)}
				if name=="stable binary"&&(got.Kind!=PathRegular||got.SHA256!=fmt.Sprintf("%x",sha256.Sum256(payload))){t.Fatal("wrong descriptor digest")}
				if name=="stable directory"&&(got.Kind!=PathDirectory||got.SHA256!=""){t.Fatal("wrong directory evidence")}
			}else{
				if hook!=nil&&!called{t.Fatal("mutation hook not reached")}
				if err!=errFixtureObservation||got!=(ProtectedPathEvidence{}){t.Fatal("unsafe descriptor evidence accepted")}
			}
		})
	}
}

// Direct descriptor ACL positive/negative control. No path-based ls result
// is used here, so a broken native call cannot silently pass both cases.
func TestHostedDarwinDescriptorACLControl(t *testing.T){
	if os.Getenv("CI")!="true"||os.Getenv("GITHUB_ACTIONS")!="true"||os.Getuid()==0{t.Skip("hosted only")}
	root,err:=os.MkdirTemp("/private/tmp",fixturePrefix)
	if err!=nil{t.Fatal(err)}
	defer os.RemoveAll(root)
	path:=filepath.Join(root,"binary")
	if err:=os.WriteFile(path,[]byte("inert fixture"),0600);err!=nil{t.Fatal(err)}
	f,err:=os.Open(path)
	if err!=nil{t.Fatal(err)}
	defer f.Close()
	if !fixtureFDNoACL(f){t.Fatal("fresh descriptor absence candidate unavailable")}
	ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel()
	if err:=exec.CommandContext(ctx,"/bin/chmod","+a","everyone allow read",path).Run();err!=nil{t.Fatal(err)}
	if fixtureFDNoACL(f){t.Fatal("descriptor ACL was not rejected")}
	if err:=exec.CommandContext(ctx,"/bin/chmod","-N",path).Run();err!=nil{t.Fatal(err)}
	if !fixtureFDNoACL(f){t.Fatal("descriptor ACL restoration not observed")}
}
