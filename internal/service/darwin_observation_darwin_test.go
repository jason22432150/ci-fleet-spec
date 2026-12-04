//go:build darwin

package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestHostedDarwinFixtureObservation(t *testing.T){
	if os.Getenv("CI")!="true"||os.Getenv("GITHUB_ACTIONS")!="true"||os.Getuid()==0{
		t.Skip("unprivileged hosted Darwin fixture only")
	}
	ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second)
	defer cancel()
	root,err:=os.MkdirTemp("/private/tmp",fixturePrefix)
	if err!=nil{t.Fatal(err)}
	t.Cleanup(func(){if err:=os.RemoveAll(root);err!=nil{t.Error("fixture cleanup failed")}})
	payload:=bytes.Repeat([]byte("synthetic-service-fixture"),256)
	binary:=filepath.Join(root,"binary")
	if err:=os.WriteFile(binary,payload,0555);err!=nil{t.Fatal(err)}
	if err:=os.Chmod(binary,0555);err!=nil{t.Fatal(err)}
	state:=filepath.Join(root,"state")
	if err:=os.Mkdir(state,0700);err!=nil{t.Fatal(err)}
	got,err:=observeDarwinFixturePath(ctx,root,"binary")
	if err!=nil||got.Path!=binary||got.Kind!=PathRegular||got.Mode!=0555||got.Links!=1||
		got.UID!=uint32(os.Geteuid())||got.Size!=int64(len(payload))||
		got.SHA256!=fmt.Sprintf("%x",sha256.Sum256(payload))||!got.NoACL||!got.StableObservation{
		t.Fatal("binary observation failed",err)
	}
	got,err=observeDarwinFixturePath(ctx,root,"state")
	if err!=nil||got.Kind!=PathDirectory||got.Mode!=0700||got.SHA256!=""||!got.NoACL||!got.StableObservation{
		t.Fatal("directory observation failed",err)
	}
	deny:=func(name string){
		t.Helper()
		got,err:=observeDarwinFixturePath(ctx,root,name)
		if err!=errFixtureObservation||got!=(ProtectedPathEvidence{}){t.Fatal("unsafe fixture accepted")}
	}
	t.Run("hardlink",func(t *testing.T){
		alias:=filepath.Join(root,"alias")
		if err:=os.Link(binary,alias);err!=nil{t.Fatal(err)}
		deny("binary")
		if err:=os.Remove(alias);err!=nil{t.Fatal(err)}
	})
	t.Run("acl",func(t *testing.T){
		cmd:=exec.CommandContext(ctx,"/bin/chmod","+a","everyone allow read",binary)
		if err:=cmd.Run();err!=nil{t.Fatal("could not add synthetic ACL",err)}
		deny("binary")
		cmd=exec.CommandContext(ctx,"/bin/chmod","-N",binary)
		if err:=cmd.Run();err!=nil{t.Fatal("could not remove synthetic ACL",err)}
		if _,err:=observeDarwinFixturePath(ctx,root,"binary");err!=nil{t.Fatal("ACL restoration not observed",err)}
	})
	t.Run("symlink",func(t *testing.T){
		if err:=os.Rename(binary,binary+".saved");err!=nil{t.Fatal(err)}
		if err:=os.Symlink(binary+".saved",binary);err!=nil{t.Fatal(err)}
		deny("binary")
		if err:=os.Remove(binary);err!=nil{t.Fatal(err)}
		if err:=os.Rename(binary+".saved",binary);err!=nil{t.Fatal(err)}
	})
	t.Run("fifo",func(t *testing.T){
		if err:=os.Rename(binary,binary+".saved");err!=nil{t.Fatal(err)}
		if err:=syscall.Mkfifo(binary,0600);err!=nil{t.Fatal(err)}
		deny("binary")
		if err:=os.Remove(binary);err!=nil{t.Fatal(err)}
		if err:=os.Rename(binary+".saved",binary);err!=nil{t.Fatal(err)}
	})
	t.Run("missing",func(t *testing.T){
		if err:=os.Rename(binary,binary+".saved");err!=nil{t.Fatal(err)}
		deny("binary")
		if err:=os.Rename(binary+".saved",binary);err!=nil{t.Fatal(err)}
	})
	t.Run("invalid scope",func(t *testing.T){
		deny("../binary")
		if got,err:=observeDarwinFixturePath(ctx,"/Library/Application Support/CI-Fleet","binary");err!=errFixtureObservation||got!=(ProtectedPathEvidence{}){
			t.Fatal("production path accepted")
		}
	})
	t.Run("canceled",func(t *testing.T){
		canceled,stop:=context.WithCancel(context.Background());stop()
		if got,err:=observeDarwinFixturePath(canceled,root,"binary");err!=errFixtureObservation||got!=(ProtectedPathEvidence{}){
			t.Fatal("canceled observation accepted")
		}
	})
}

func TestDarwinFixtureACLPresentation(t *testing.T){
	for _,raw:=range []string{"","-r-xr-xr-x+ 1 runner staff 4096 binary\n","-r-xr-xr-x@ 1 runner staff 4096 binary\n","-r-xr-xr-x  1 runner staff 4096 binary\n 0: everyone allow read\n","-r-xr-xr-x  1 runner staff 4096 binary"}{
		if fixtureNoACL([]byte(raw),PathRegular){t.Fatal("unsafe ACL presentation accepted")}
	}
	if !fixtureNoACL([]byte("-r-xr-xr-x  1 runner staff 4096 binary\n"),PathRegular){t.Fatal("ordinary mode rejected")}
}
