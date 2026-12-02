//go:build darwin || linux

package poc

import (
 "context"
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "io"
 "io/fs"
 "os"
 "path/filepath"
 "syscall"
)

func runnerTreeMetadata(info os.FileInfo,uid int,e runnerTreeEntry)bool{
 if info==nil{return false}
 st,ok:=info.Sys().(*syscall.Stat_t)
 if !ok || int(st.Uid)!=uid{return false}
 // POSIX symlink mode is not the target's access mode. Never use it
 // to infer target permissions; verify the target independently.
 if e.link!=""{return info.Mode()&os.ModeType==os.ModeSymlink && st.Nlink==1}
 if info.Mode()&0022!=0 || info.Mode().Perm()&0400==0{return false}
 if e.dir{return info.IsDir() && info.Mode()&os.ModeType==os.ModeDir && info.Mode()&0100!=0 &&
  info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky)==0}
 return info.Mode().IsRegular() && info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky)==0 &&
  st.Nlink==1 && info.Size()==e.size && (info.Mode()&0100!=0)==e.executable
}
func sameTreeFile(a,b os.FileInfo)bool{
 return a!=nil && b!=nil && os.SameFile(a,b) && a.Mode()==b.Mode() &&
  a.Size()==b.Size() && a.ModTime().Equal(b.ModTime())
}
// Exact read-only file/directory set and content comparison. No following
// links, no extraction or process start. Reject even benign extras until
// their origin is reviewed. This is an observation, not an immutable tree
// or descriptor-relative launch fence. Never execute staged files as root.
func VerifyNativeRunnerTree(ctx context.Context,m *RunnerTreeManifest,root string,uid int)error{
 deny:=errors.New("runner package tree mismatch or unsupported metadata; retain stage")
 if m==nil || m.EntryCount()==0 || uid<=0 || ctx.Err()!=nil ||
  !filepath.IsAbs(root) || filepath.Clean(root)!=root{return deny}
 canonical,err:=filepath.EvalSymlinks(root)
 if err!=nil || canonical!=root{return deny}
 rootInfo,err:=os.Lstat(root)
 if err!=nil || !runnerTreeMetadata(rootInfo,uid,runnerTreeEntry{dir:true}) || rootInfo.Mode()!=os.ModeDir|0700{return deny}
 seen:=make(map[string]os.FileInfo)
 err=filepath.WalkDir(root,func(p string,d fs.DirEntry,walkErr error)error{
  if walkErr!=nil || ctx.Err()!=nil{return deny}
  if p==root{return nil}
  rel,err:=filepath.Rel(root,p);if err!=nil{return deny}
  name:=filepath.ToSlash(rel)
  e,ok:=m.entries[name];if !ok{return deny}
  info,err:=os.Lstat(p)
  if err!=nil || !runnerTreeMetadata(info,uid,e){return deny}
  if e.link!=""{
   // WalkDir and Lstat do not follow the final link. Verify its exact
   // text; target content is checked at its own manifest path.
   target,err:=os.Readlink(p);if err!=nil || target!=e.link{return deny}
  }else{
   canon,err:=filepath.EvalSymlinks(p)
   if err!=nil || canon!=p{return deny}
  }
  if !e.dir && e.link==""{
   fd,err:=syscall.Open(p,syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0)
   if err!=nil{return deny}
   f:=os.NewFile(uintptr(fd),p);defer f.Close()
   before,err:=f.Stat()
   if err!=nil || !runnerTreeMetadata(before,uid,e) || !sameTreeFile(info,before){return deny}
   hash:=sha256.New()
   n,err:=io.Copy(hash,io.LimitReader(f,e.size+1))
   if err!=nil || n!=e.size || hex.EncodeToString(hash.Sum(nil))!=e.digest{return deny}
   after,err:=f.Stat()
   if err!=nil || !runnerTreeMetadata(after,uid,e) || !sameTreeFile(before,after){return deny}
  }
  current,err:=os.Lstat(p)
  if err!=nil || !runnerTreeMetadata(current,uid,e) || !sameTreeFile(info,current){return deny}
  seen[name]=info
  return nil
 })
 if err!=nil || len(seen)!=len(m.entries){return deny}
 for name,info:=range seen{
  if ctx.Err()!=nil{return deny}
  current,err:=os.Lstat(filepath.Join(root,filepath.FromSlash(name)))
  e:=m.entries[name]
  if err!=nil || !runnerTreeMetadata(current,uid,e) || !sameTreeFile(info,current){return deny}
  if e.link!=""{
   target,err:=os.Readlink(filepath.Join(root,filepath.FromSlash(name)))
   if err!=nil || target!=e.link{return deny}
  }
 }
 after,err:=os.Lstat(root)
 if err!=nil || !sameTreeFile(rootInfo,after) || ctx.Err()!=nil{return deny}
 return nil
}
