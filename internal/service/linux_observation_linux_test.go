//go:build linux

package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func linuxHostedFixture(t *testing.T)(string,[]byte,string){
	t.Helper()
	if os.Getenv("CI")!="true"||os.Getenv("GITHUB_ACTIONS")!="true"||os.Getuid()==0{t.Skip("unprivileged hosted only")}
	root,err:=os.MkdirTemp("/tmp",linuxFixturePrefix)
	if err!=nil{t.Fatal(err)}
	t.Cleanup(func(){
		for _,p:=range []string{root,root+".saved"}{if err:=os.RemoveAll(p);err!=nil{t.Error("fixture cleanup failed")}}
	})
	payload:=bytes.Repeat([]byte("inert independently pinned Linux fixture"),128)
	if err:=os.WriteFile(filepath.Join(root,"binary"),payload,0600);err!=nil{t.Fatal(err)}
	if err:=os.Chmod(filepath.Join(root,"binary"),0555);err!=nil{t.Fatal(err)}
	if err:=os.Mkdir(filepath.Join(root,"state"),0700);err!=nil{t.Fatal(err)}
	return root,payload,fmt.Sprintf("%x",sha256.Sum256(payload))
}

// Linux POSIX ACL xattr v2 with a named user. Access ACL mode remains
// 0555 for a file; named entry makes it an extended ACL.
func linuxFixtureACL()[]byte{
	raw:=make([]byte,4+5*8)
	binary.LittleEndian.PutUint32(raw,2)
	for i,e:=range []struct{tag,perm uint16;id uint32}{
		{1,5,0xffffffff},{2,4,12345},{4,5,0xffffffff},{16,5,0xffffffff},{32,5,0xffffffff},
	}{
		p:=raw[4+i*8:]
		binary.LittleEndian.PutUint16(p,e.tag)
		binary.LittleEndian.PutUint16(p[2:],e.perm)
		binary.LittleEndian.PutUint32(p[4:],e.id)
	}
	return raw
}

// The user.* namespace requires write permission. Temporarily make only
// the owned fixture writable, set the attribute, restore its original
// mode, then confirm the attribute exists without relaxing the observer.
func setLinuxFixtureUserXattr(t *testing.T,path string){
	t.Helper()
	before,err:=os.Lstat(path)
	if err!=nil||!before.Mode().IsRegular()||before.Mode().Perm()!=0555{t.Fatal("unexpected fixture mode",err)}
	if err:=os.Chmod(path,0755);err!=nil{t.Fatal(err)}
	setErr:=syscall.Setxattr(path,"user.cifleet",[]byte("fixture"),0)
	if err:=os.Chmod(path,0555);err!=nil{t.Fatal(err)}
	if setErr!=nil{t.Fatal(setErr)}
	buf:=make([]byte,32)
	n,err:=syscall.Getxattr(path,"user.cifleet",buf)
	if err!=nil||n!=len("fixture")||string(buf[:n])!="fixture"{t.Fatal("user xattr positive control missing",err)}
	after,err:=os.Lstat(path)
	if err!=nil||after.Mode().Perm()!=0555{t.Fatal("fixture mode not restored",err)}
}

func TestHostedLinuxPinnedFixture(t *testing.T){
	root,_,pin:=linuxHostedFixture(t)
	ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second)
	defer cancel()
	for _,name:=range []string{"binary","state"}{
		p:=pin
		kind,mode:=PathRegular,uint32(0555)
		if name=="state"{p="";kind=PathDirectory;mode=0700}
		got,err:=observeLinuxPinnedFixture(ctx,root,name,p,nil)
		if err!=nil||!got.NoVisibleXattrs||!got.SameDeviceObserved||got.Metadata.Kind!=kind||
			got.Metadata.Mode!=mode||got.Metadata.SHA256!=p||!got.Metadata.StableObservation||
			got.Metadata.NoACL{t.Fatal("unexpected limited observation",got,err)}
	}
}

func TestHostedLinuxPinnedFixtureDenials(t *testing.T){
	for _,name:=range []string{"wrong pin","empty pin","hardlink","symlink","fifo","missing","wrong scope","user xattr","access ACL","default ACL","replace after hash","rewrite after hash","root replacement after hash","xattr after hash","cancel after hash"}{
		t.Run(name,func(t *testing.T){
			root,payload,pin:=linuxHostedFixture(t)
			ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second)
			defer cancel()
			path:=filepath.Join(root,"binary")
			must:=func(err error){t.Helper();if err!=nil{t.Fatal(err)}}
			leaf:="binary"
			observedRoot:=root
			switch name{
			case "wrong pin":pin=strings.Repeat("a",64)
			case "empty pin":pin=""
			case "hardlink":must(os.Link(path,path+".saved"))
			case "symlink":must(os.Rename(path,path+".saved"));must(os.Symlink(path+".saved",path))
			case "fifo":must(os.Remove(path));must(syscall.Mkfifo(path,0600))
			case "missing":must(os.Remove(path))
			case "wrong scope":observedRoot=root+"/state"
			case "user xattr":setLinuxFixtureUserXattr(t,path)
			case "access ACL":
				must(syscall.Setxattr(path,"system.posix_acl_access",linuxFixtureACL(),0))
				n,err:=syscall.Getxattr(path,"system.posix_acl_access",nil)
				if err!=nil||n==0{t.Fatal("ACL positive control missing",err)}
			case "default ACL":
				leaf="state";pin=""
				state:=filepath.Join(root,leaf)
				must(syscall.Setxattr(state,"system.posix_acl_default",linuxFixtureACL(),0))
				n,err:=syscall.Getxattr(state,"system.posix_acl_default",nil)
				if err!=nil||n==0{t.Fatal("default ACL positive control missing",err)}
			}
			called:=false
			hook:=func(){
				called=true
				switch name{
				case "replace after hash":must(os.Rename(path,path+".saved"));must(os.WriteFile(path,payload,0555))
				case "rewrite after hash":must(os.Chmod(path,0755));must(os.WriteFile(path,bytes.Repeat([]byte("z"),len(payload)),0755));must(os.Chmod(path,0555))
				case "root replacement after hash":must(os.Rename(root,root+".saved"));must(os.Mkdir(root,0700));must(os.WriteFile(path,payload,0555))
				case "xattr after hash":setLinuxFixtureUserXattr(t,path)
				case "cancel after hash":cancel()
				}
			}
			got,err:=observeLinuxPinnedFixture(ctx,observedRoot,leaf,pin,hook)
			if err!=errLinuxFixtureObservation||got!=(linuxFixtureEvidence{}){t.Fatal("unsafe fixture accepted")}
			if called!=strings.HasSuffix(name,"after hash"){t.Fatal("unexpected hook reachability")}
		})
	}
}

func TestHostedLinuxDescriptorXattrControl(t *testing.T){
	root,_,_:=linuxHostedFixture(t)
	path:=filepath.Join(root,"binary")
	f,err:=os.Open(path)
	if err!=nil{t.Fatal(err)}
	defer f.Close()
	if !linuxFixtureNoVisibleXattrs(f){t.Fatal("clean descriptor rejected")}
	if err:=syscall.Setxattr(path,"system.posix_acl_access",linuxFixtureACL(),0);err!=nil{t.Fatal(err)}
	if linuxFixtureNoVisibleXattrs(f){t.Fatal("descriptor ACL not detected")}
	if err:=syscall.Removexattr(path,"system.posix_acl_access");err!=nil{t.Fatal(err)}
	if !linuxFixtureNoVisibleXattrs(f){t.Fatal("clean descriptor not restored")}
	setLinuxFixtureUserXattr(t,path)
	if linuxFixtureNoVisibleXattrs(f){t.Fatal("descriptor user xattr not detected")}
	if err:=os.Chmod(path,0755);err!=nil{t.Fatal(err)}
	removeErr:=syscall.Removexattr(path,"user.cifleet")
	if err:=os.Chmod(path,0555);err!=nil{t.Fatal(err)}
	if removeErr!=nil{t.Fatal(removeErr)}
	if !linuxFixtureNoVisibleXattrs(f){t.Fatal("descriptor clean state not restored after user xattr removal")}

}
