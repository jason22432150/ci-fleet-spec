//go:build darwin && cgo

package service

/*
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <sys/acl.h>
#include <sys/attr.h>
#include <stdint.h>

static int fixture_open_leaf(int dir, int directory) {
    const char *name = directory ? "state" : "binary";
    int flags = O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK;
    if (directory) flags |= O_DIRECTORY;
    return openat(dir, name, flags);
}

// Darwin's public volume capability API, not FreeBSD's pathconf selector.
// Request only fixed-size volume capabilities from the same descriptor.
// Both valid and supported bits must be set; never accept unknown support.
static int fixture_fd_supports_acl(int fd) {
    struct attrlist attrs = {0};
    struct {
        uint32_t length;
        vol_capabilities_attr_t caps;
    } __attribute__((packed, aligned(4))) result = {0};
    attrs.bitmapcount = ATTR_BIT_MAP_COUNT;
    attrs.volattr = ATTR_VOL_INFO | ATTR_VOL_CAPABILITIES;
    if (fgetattrlist(fd, &attrs, &result, sizeof(result), 0) != 0 ||
        result.length != sizeof(result)) return 0;
    return (result.caps.valid[VOL_CAPABILITIES_INTERFACES] & VOL_CAP_INT_EXTENDED_SECURITY) != 0 &&
           (result.caps.capabilities[VOL_CAPABILITIES_INTERFACES] & VOL_CAP_INT_EXTENDED_SECURITY) != 0;
}

// On the hosted fixture, ENOENT is an absence candidate only. The Go
// caller also requires a valid stable descriptor and independent ls evidence.
// Reject any returned ACL, unsupported capability or unexpected error.
static int fixture_fd_acl_absence_candidate(int fd) {
    if (!fixture_fd_supports_acl(fd)) return 0;
    errno = 0;
    acl_t acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED);
    int saved = errno;
    if (acl != NULL) {
        acl_free(acl);
        return 0;
    }
    return saved == ENOENT;
}
*/
import "C"

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

func fixtureFDNoACL(f *os.File) bool {
	if f==nil{return false}
	// Control keeps the fd live for the native call.
	raw,err:=f.SyscallConn()
	if err!=nil{return false}
	ok:=false
	err=raw.Control(func(fd uintptr){
		ok=C.fixture_fd_acl_absence_candidate(C.int(fd))==1
	})
	return err==nil&&ok
}

// observeDarwinDescriptorFixture is a hosted-only experiment, not a
// production path verifier. The optional hook enables deterministic
// mutation tests at the precise point after opening the leaf.
func observeDarwinDescriptorFixture(ctx context.Context,root,name string,afterOpen func())(ProtectedPathEvidence,error){
	return observeDarwinDescriptorFixtureCore(ctx,root,name,"",afterOpen,nil)
}

// A digest pin must be supplied independently of the observed bytes.
// This is a bounded hosted observation, not a reusable execution permit.
func observeDarwinPinnedFixtureBinary(ctx context.Context,root,expectedDigest string,afterHash func())(ProtectedPathEvidence,error){
	if !validServiceDigest(expectedDigest){return ProtectedPathEvidence{},errFixtureObservation}
	return observeDarwinDescriptorFixtureCore(ctx,root,"binary",expectedDigest,nil,afterHash)
}

func observeDarwinDescriptorFixtureCore(ctx context.Context,root,name,expectedDigest string,afterOpen,afterHash func())(ProtectedPathEvidence,error){
	deny:=func()(ProtectedPathEvidence,error){return ProtectedPathEvidence{},errFixtureObservation}
	if ctx==nil||ctx.Err()!=nil||os.Getuid()==0||os.Getuid()!=os.Geteuid()||
		os.Getenv("CI")!="true"||os.Getenv("GITHUB_ACTIONS")!="true"||
		(name!="binary"&&name!="state"){return deny()}
	rootBefore,ok:=fixtureRoot(root)
	if !ok{return deny()}
	rootFD,err:=syscall.Open(root,syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY|syscall.O_CLOEXEC,0)
	if err!=nil{return deny()}
	dir:=os.NewFile(uintptr(rootFD),root)
	defer dir.Close()
	rootOpened,err:=dir.Stat()
	if err!=nil||!sameFixtureMetadata(rootBefore,rootOpened)||
		!fixtureFDNoACL(dir)||!observeFixtureACL(ctx,root,PathDirectory){return deny()}
	path:=filepath.Join(root,name)
	initial,err:=os.Lstat(path)
	if err!=nil{return deny()}
	kind:=PathRegular
	directory:=C.int(0)
	if name=="state" {
		kind=PathDirectory
		directory=1
		if !initial.IsDir(){return deny()}
	} else if !initial.Mode().IsRegular()||initial.Size()<256||initial.Size()>fixtureMaxBytes{return deny()}
	// Root descriptor remains open; relative name is fixed in C.
	fd:=C.fixture_open_leaf(C.int(rootFD),directory)
	if fd<0{return deny()}
	f:=os.NewFile(uintptr(fd),path)
	defer f.Close()
	before,err:=f.Stat()
	if err!=nil||!sameFixtureMetadata(initial,before){return deny()}
	st,ok:=before.Sys().(*syscall.Stat_t)
	if !ok||st.Nlink==0||st.Uid!=uint32(os.Geteuid())||
		(kind==PathRegular&&st.Nlink!=1)||
		!fixtureFDNoACL(f)||!observeFixtureACL(ctx,path,kind){return deny()}
	if afterOpen!=nil {afterOpen()}
	if ctx.Err()!=nil{return deny()}
	var digest string
	if kind==PathRegular {
		h:=sha256.New()
		n,err:=io.Copy(h,io.LimitReader(f,fixtureMaxBytes+1))
		if err!=nil||n!=before.Size()||n>fixtureMaxBytes{return deny()}
		digest=hex.EncodeToString(h.Sum(nil))
		if expectedDigest!=""&&digest!=expectedDigest{return deny()}
	}
	// Run late mutation tests only after the descriptor bytes have matched
	// the independent pin, but before final ACL and identity rechecks.
	if afterHash!=nil {afterHash()}
	if ctx.Err()!=nil{return deny()}
	if !fixtureFDNoACL(f)||!observeFixtureACL(ctx,path,kind)||
		!fixtureFDNoACL(dir)||!observeFixtureACL(ctx,root,PathDirectory){return deny()}
	after,err:=f.Stat()
	current,pathErr:=os.Lstat(path)
	rootAfter,rootOK:=fixtureRoot(root)
	dirAfter,dirErr:=dir.Stat()
	if err!=nil||pathErr!=nil||!rootOK||dirErr!=nil||
		!sameFixtureMetadata(rootBefore,rootAfter)||!sameFixtureMetadata(rootOpened,dirAfter)||
		!sameFixtureMetadata(before,after)||!sameFixtureMetadata(before,current)||ctx.Err()!=nil{return deny()}
	return ProtectedPathEvidence{Path:path,Kind:kind,UID:st.Uid,GID:st.Gid,
		Mode:uint32(st.Mode)&07777,Links:uint64(st.Nlink),Size:before.Size(),
		SHA256:digest,NoACL:true,StableObservation:true},nil
}
