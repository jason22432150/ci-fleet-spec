//go:build darwin

package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

var errFixtureObservation = errors.New("hosted service fixture observation unavailable")

const fixturePrefix = "cifleet-service-observation-"
const fixtureMaxBytes = 256 << 20

// sameFixtureMetadata excludes access time: reading the file can change it.
func sameFixtureMetadata(a,b os.FileInfo) bool {
	if a==nil||b==nil||a.Mode()!=b.Mode()||a.Size()!=b.Size(){return false}
	x,ok:=a.Sys().(*syscall.Stat_t)
	y,ok2:=b.Sys().(*syscall.Stat_t)
	return ok&&ok2&&x.Dev==y.Dev&&x.Ino==y.Ino&&x.Uid==y.Uid&&x.Gid==y.Gid&&
		x.Nlink==y.Nlink&&x.Mtimespec==y.Mtimespec&&x.Ctimespec==y.Ctimespec&&x.Flags==y.Flags
}

// Require exactly one ordinary ls metadata line, with no ACL or xattr
// marker. Reject unknown presentation instead of inferring no ACL.
func fixtureNoACL(raw []byte, kind PathKind) bool {
	if len(raw)<12||len(raw)>4096||raw[len(raw)-1]!='\n'||bytes.Count(raw,[]byte("\n"))!=1||raw[10]!=' ' {return false}
	return (kind==PathDirectory&&raw[0]=='d')||(kind==PathRegular&&raw[0]=='-')
}

type fixtureACLBuffer struct { data bytes.Buffer }
func(b *fixtureACLBuffer)Write(p []byte)(int,error){
	if len(p)>4096-b.data.Len(){return 0,errFixtureObservation}
	return b.data.Write(p)
}

func observeFixtureACL(ctx context.Context,path string,kind PathKind)bool{
	bounded,cancel:=context.WithTimeout(ctx,3*time.Second)
	defer cancel()
	cmd:=exec.CommandContext(bounded,"/bin/ls","-lde",path)
	cmd.Env=[]string{"PATH=/usr/bin:/bin","LC_ALL=C"}
	cmd.Dir="/"
	var out fixtureACLBuffer
	cmd.Stdout=&out
	cmd.Stderr=io.Discard
	return cmd.Run()==nil&&fixtureNoACL(out.data.Bytes(),kind)
}

func fixtureRoot(path string)(os.FileInfo,bool){
	if filepath.Dir(path)!="/private/tmp"||filepath.Clean(path)!=path||
		!strings.HasPrefix(filepath.Base(path),fixturePrefix){return nil,false}
	canonical,err:=filepath.EvalSymlinks(path)
	if err!=nil||canonical!=path{return nil,false}
	info,err:=os.Lstat(path)
	if err!=nil||info.Mode()!=os.ModeDir|0700{return nil,false}
	st,ok:=info.Sys().(*syscall.Stat_t)
	return info,ok&&st.Uid==uint32(os.Geteuid())
}

// This deliberately unexported observation seam only supports an
// unprivileged hosted disposable directory and two fixed leaf names.
// It is not a production collector or a launch/install permit.
// Path-based ACL inspection and metadata rechecks do not close TOCTOU.
func observeDarwinFixturePath(ctx context.Context,root,name string)(ProtectedPathEvidence,error){
	deny:=func()(ProtectedPathEvidence,error){return ProtectedPathEvidence{},errFixtureObservation}
	if ctx==nil||ctx.Err()!=nil||os.Getuid()==0||os.Getuid()!=os.Geteuid()||
		os.Getenv("CI")!="true"||os.Getenv("GITHUB_ACTIONS")!="true"||
		(name!="binary"&&name!="state"){return deny()}
	rootBefore,ok:=fixtureRoot(root)
	if !ok{return deny()}
	path:=filepath.Join(root,name)
	initial,err:=os.Lstat(path)
	if err!=nil{return deny()}
	kind:=PathRegular
	flags:=syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK
	if name=="state" {
		kind=PathDirectory
		flags|=syscall.O_DIRECTORY
		if !initial.IsDir(){return deny()}
	} else if !initial.Mode().IsRegular()||initial.Size()<256||initial.Size()>fixtureMaxBytes{return deny()}
	fd,err:=syscall.Open(path,flags,0)
	if err!=nil{return deny()}
	f:=os.NewFile(uintptr(fd),path)
	defer f.Close()
	before,err:=f.Stat()
	if err!=nil||!sameFixtureMetadata(initial,before){return deny()}
	st,ok:=before.Sys().(*syscall.Stat_t)
	if !ok||st.Nlink==0||st.Uid!=uint32(os.Geteuid())||
		(kind==PathRegular&&st.Nlink!=1)||!observeFixtureACL(ctx,path,kind){return deny()}
	var digest string
	if kind==PathRegular {
		h:=sha256.New()
		n,err:=io.Copy(h,io.LimitReader(f,fixtureMaxBytes+1))
		if err!=nil||n!=before.Size()||n>fixtureMaxBytes{return deny()}
		digest=hex.EncodeToString(h.Sum(nil))
	}
	after,err:=f.Stat()
	current,pathErr:=os.Lstat(path)
	rootAfter,rootOK:=fixtureRoot(root)
	if err!=nil||pathErr!=nil||!rootOK||!sameFixtureMetadata(rootBefore,rootAfter)||
		!sameFixtureMetadata(before,after)||!sameFixtureMetadata(before,current)||
		!observeFixtureACL(ctx,path,kind)||ctx.Err()!=nil{return deny()}
	return ProtectedPathEvidence{Path:path,Kind:kind,UID:st.Uid,GID:st.Gid,
		Mode:uint32(st.Mode)&07777,Links:uint64(st.Nlink),Size:before.Size(),
		SHA256:digest,NoACL:true,StableObservation:true},nil
}
