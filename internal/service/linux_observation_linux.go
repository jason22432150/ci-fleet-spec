//go:build linux

package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

var errLinuxFixtureObservation = errors.New("hosted Linux fixture observation unavailable")

const linuxFixturePrefix = "cifleet-linux-observation-"
const linuxFixtureMaxBytes = 256 << 20

func linuxFixtureSame(a,b os.FileInfo)bool{
	if a==nil||b==nil{return false}
	x,ok:=a.Sys().(*syscall.Stat_t)
	y,ok2:=b.Sys().(*syscall.Stat_t)
	return ok&&ok2&&x.Dev==y.Dev&&x.Ino==y.Ino&&x.Mode==y.Mode&&
		x.Uid==y.Uid&&x.Gid==y.Gid&&x.Nlink==y.Nlink&&x.Size==y.Size&&
		x.Mtim==y.Mtim&&x.Ctim==y.Ctim
}

// A zero-length visible xattr list on this descriptor is required.
// Nonempty, unsupported or failed queries deny. Linux can hide attributes
// from unprivileged callers; this is not a complete privileged xattr audit.
func linuxFixtureNoVisibleXattrs(f *os.File)bool{
	if f==nil{return false}
	raw,err:=f.SyscallConn()
	if err!=nil{return false}
	ok:=false
	err=raw.Control(func(fd uintptr){
		n,_,errno:=syscall.Syscall(syscall.SYS_FLISTXATTR,fd,0,0)
		ok=errno==0&&n==0
	})
	return err==nil&&ok
}

func linuxFixtureRoot(root string)(os.FileInfo,bool){
	if filepath.Dir(root)!="/tmp"||filepath.Clean(root)!=root||!strings.HasPrefix(filepath.Base(root),linuxFixturePrefix){return nil,false}
	resolved,err:=filepath.EvalSymlinks(root)
	if err!=nil||resolved!=root{return nil,false}
	info,err:=os.Lstat(root)
	if err!=nil||!info.IsDir()||info.Mode()!=os.ModeDir|0700{return nil,false}
	st,ok:=info.Sys().(*syscall.Stat_t)
	return info,ok&&st.Uid==uint32(os.Geteuid())
}

// Separate fixture result: do not turn limited native observations into
// LinuxProtectedPathEvidence mount or complete xattr assertions.
type linuxFixtureEvidence struct {
	Metadata ProtectedPathEvidence
	NoVisibleXattrs bool
	SameDeviceObserved bool
}

// Observe only an owned, direct /tmp fixture and a fixed leaf. Never
// use this as a production path verifier or executable launch authority.
func observeLinuxPinnedFixture(ctx context.Context,root,name,pin string,afterHash func())(linuxFixtureEvidence,error){
	deny:=func()(linuxFixtureEvidence,error){return linuxFixtureEvidence{},errLinuxFixtureObservation}
	if ctx==nil||ctx.Err()!=nil||os.Getuid()==0||os.Getuid()!=os.Geteuid()||
		os.Getenv("CI")!="true"||os.Getenv("GITHUB_ACTIONS")!="true"{return deny()}
	if !((name=="binary"&&validServiceDigest(pin))||(name=="state"&&pin=="")){return deny()}
	initialRoot,ok:=linuxFixtureRoot(root)
	if !ok{return deny()}
	rootFD,err:=syscall.Open(root,syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC,0)
	if err!=nil{return deny()}
	dir:=os.NewFile(uintptr(rootFD),root)
	defer dir.Close()
	rootOpened,err:=dir.Stat()
	if err!=nil||!linuxFixtureSame(initialRoot,rootOpened)||!linuxFixtureNoVisibleXattrs(dir){return deny()}
	path:=filepath.Join(root,name)
	initial,err:=os.Lstat(path)
	if err!=nil{return deny()}
	flags:=syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK
	kind:=PathRegular
	if name=="state"{
		kind=PathDirectory
		flags|=syscall.O_DIRECTORY
		if !initial.IsDir(){return deny()}
	}else if !initial.Mode().IsRegular()||initial.Size()<256||initial.Size()>linuxFixtureMaxBytes{return deny()}
	fd,err:=syscall.Openat(rootFD,name,flags,0)
	if err!=nil{return deny()}
	f:=os.NewFile(uintptr(fd),path)
	defer f.Close()
	before,err:=f.Stat()
	if err!=nil||!linuxFixtureSame(initial,before)||!linuxFixtureNoVisibleXattrs(f){return deny()}
	st,ok:=before.Sys().(*syscall.Stat_t)
	rootStat,rootOK:=rootOpened.Sys().(*syscall.Stat_t)
	if !ok||!rootOK||st.Uid!=uint32(os.Geteuid())||st.Dev!=rootStat.Dev||st.Nlink==0{return deny()}
	if kind==PathRegular&&(st.Nlink!=1||st.Mode&07777!=0555){return deny()}
	if kind==PathDirectory&&st.Mode&07777!=0700{return deny()}
	var digest string
	if kind==PathRegular{
		h:=sha256.New()
		n,err:=io.Copy(h,io.LimitReader(f,linuxFixtureMaxBytes+1))
		if err!=nil||n!=before.Size()||n>linuxFixtureMaxBytes{return deny()}
		digest=hex.EncodeToString(h.Sum(nil))
		if digest!=pin{return deny()}
	}
	if afterHash!=nil{afterHash()}
	if ctx.Err()!=nil||!linuxFixtureNoVisibleXattrs(f)||!linuxFixtureNoVisibleXattrs(dir){return deny()}
	after,err:=f.Stat()
	current,pathErr:=os.Lstat(path)
	rootAfter,rootOK:=linuxFixtureRoot(root)
	dirAfter,dirErr:=dir.Stat()
	if err!=nil||pathErr!=nil||!rootOK||dirErr!=nil||
		!linuxFixtureSame(before,after)||!linuxFixtureSame(before,current)||
		!linuxFixtureSame(initialRoot,rootAfter)||!linuxFixtureSame(rootOpened,dirAfter)||ctx.Err()!=nil{return deny()}
	return linuxFixtureEvidence{
		Metadata:ProtectedPathEvidence{Path:path,Kind:kind,UID:st.Uid,GID:st.Gid,
			Mode:st.Mode&07777,Links:uint64(st.Nlink),Size:st.Size,SHA256:digest,StableObservation:true},
		NoVisibleXattrs:true,SameDeviceObserved:true,
	},nil
}
