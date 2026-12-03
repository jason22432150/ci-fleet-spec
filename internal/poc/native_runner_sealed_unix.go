//go:build darwin || linux

package poc

import (
 "archive/tar"
 "bytes"
 "compress/gzip"
 "context"
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "io"
 "os"
 "path/filepath"
 "runtime"
 "sort"
 "strings"
 "syscall"
)

// A protected payload snapshot, not a launch permit. Its private
// evidence ancestor deliberately prevents Runner access.
type NativeSealedPayload struct{
 Entries int
 ListenerSHA string
}

// Root-controlled credential-free snapshot. Never copy the mutable
// extracted stage, invoke root tar, overwrite, or delete evidence.
func PrepareNativeSealedPayload(ctx context.Context,stage string,archive io.Reader)(NativeSealedPayload,error){
 return prepareNativeProtectedPayload(ctx,stage,archive,nil)
}

// PrepareNativeRuntimeCandidate materializes a fresh pinned payload plus
// empty runtime placeholders inside the PRIVATE root evidence ancestor.
// No ACL is granted and no command can run from this candidate as Runner.
// This is not a launch permit or a complete effective-access audit.
func PrepareNativeRuntimeCandidate(ctx context.Context,stage string,archive io.Reader,runnerUID,runnerGID int)(NativeSealedPayload,error){
 if runnerUID<=0 || runnerUID>2147483647 || runnerGID<=0 || runnerGID>2147483647 || runnerGID==80{
  return NativeSealedPayload{},errors.New("protected runtime identity denied")
 }
 return prepareNativeProtectedPayload(ctx,stage,archive,&nativeRuntimeOwner{runnerUID,runnerGID})
}

func prepareNativeProtectedPayload(ctx context.Context,stage string,archive io.Reader,owner *nativeRuntimeOwner)(NativeSealedPayload,error){
 deny:=errors.New("protected payload preparation denied; retain evidence")
 if runtime.GOOS!="darwin" || runtime.GOARCH!="amd64" ||
  os.Getuid()!=0 || os.Geteuid()!=0 || !NativeStageNameValid(stage) ||
  ctx.Err()!=nil{return NativeSealedPayload{},deny}
 parent:=NativeSupervisorEvidenceRoot
 for d:=parent;;d=filepath.Dir(d){
  info,err:=os.Lstat(d)
  if err!=nil || !info.IsDir() || info.Mode().Perm()&0022!=0{return NativeSealedPayload{},deny}
  st,ok:=info.Sys().(*syscall.Stat_t)
  if !ok || st.Uid!=0 || (d==parent && info.Mode()!=os.ModeDir|0700){return NativeSealedPayload{},deny}
  if d=="/"{break}
 }
 p,err:=PinnedRunnerPackage("darwin","amd64")
 if err!=nil{return NativeSealedPayload{},deny}
 if owner!=nil{return materializeSealedRunnerLayout(ctx,parent,stage+".runtime",archive,p,0,owner)}
 return materializeSealedRunner(ctx,parent,stage+".payload",archive,p,0)
}
// Separate the pinned archive namespace from known v2.338.2 runtime
// paths before reserving a snapshot. This is a collision guard, not a
// complete JIT key allowlist, runtime layout, or effective ACL check.
// Case folding is required even on case-sensitive test filesystems.
func nativeRuntimeNamespaceClear(m *RunnerTreeManifest)bool{
 if m==nil || m.EntryCount()==0{return false}
 for name:=range m.entries{
  top,_,_:=strings.Cut(name,"/")
  switch strings.ToLower(top){
  case "_diag","_work",".runner",".runner_migrated",".credentials",
   ".credentials_migrated",".credentials_rsaparams",".service",
   ".credential_store.keychain",".credential_store",".certificates",
   ".options",".setup_info",".env",".path","update.finished":
   return false
  }
 }
 return true
}

func syncSealedDir(path string)error{
 f,err:=os.Open(path);if err!=nil{return err};defer f.Close()
 return f.Sync()
}

// Private fixture seam. Verify the bounded archive bytes before creating
// any paths. Decode those same bytes; never apply tar ownership, ACLs,
// extended attributes or arbitrary permissions. Links are created last.
func materializeSealedRunner(ctx context.Context,parent,name string,archive io.Reader,p RunnerPackage,uid int)(NativeSealedPayload,error){
 return materializeSealedRunnerLayout(ctx,parent,name,archive,p,uid,nil)
}

func materializeSealedRunnerLayout(ctx context.Context,parent,name string,archive io.Reader,p RunnerPackage,uid int,owner *nativeRuntimeOwner)(NativeSealedPayload,error){
 return materializeSealedRunnerLayoutKind(ctx,parent,name,archive,p,uid,owner,false)
}

// Private unconfigured version-only fixture. No config placeholders,
// credential input, publication, ACL grant or execution. No production caller.
func materializeNativeVersionOnly(ctx context.Context,parent,name string,archive io.Reader,p RunnerPackage,uid int,owner nativeRuntimeOwner)(NativeSealedPayload,error){
 return materializeSealedRunnerLayoutKind(ctx,parent,name,archive,p,uid,&owner,true)
}

func materializeSealedRunnerLayoutKind(ctx context.Context,parent,name string,archive io.Reader,p RunnerPackage,uid int,owner *nativeRuntimeOwner,versionOnly bool)(NativeSealedPayload,error){
 deny:=errors.New("sealed runner payload not verified; retain reservation")
 if (versionOnly && owner==nil) || (owner!=nil && !owner.valid()){return NativeSealedPayload{},deny}
 if ctx.Err()!=nil || archive==nil || uid!=os.Geteuid() || p.Size<=0 || p.Size>1<<30 ||
  filepath.Base(name)!=name || name=="." || name==".." || name=="" ||
  !filepath.IsAbs(parent) || filepath.Clean(parent)!=parent{return NativeSealedPayload{},deny}
 canonical,err:=filepath.EvalSymlinks(parent)
 if err!=nil || canonical!=parent{return NativeSealedPayload{},deny}
 info,err:=os.Lstat(parent)
 if err!=nil || info.Mode()!=os.ModeDir|0700{return NativeSealedPayload{},deny}
 st,ok:=info.Sys().(*syscall.Stat_t);if !ok || int(st.Uid)!=uid{return NativeSealedPayload{},deny}
 raw,err:=io.ReadAll(io.LimitReader(archive,p.Size+1))
 if err!=nil || int64(len(raw))!=p.Size || ctx.Err()!=nil{return NativeSealedPayload{},deny}
 sum:=sha256.Sum256(raw)
 if hex.EncodeToString(sum[:])!=p.SHA256{return NativeSealedPayload{},deny}
 m,err:=deriveRunnerManifest(bytes.NewReader(raw),p)
 if err!=nil || !nativeRuntimeNamespaceClear(m) || ctx.Err()!=nil{return NativeSealedPayload{},deny}
 current,err:=os.Lstat(parent)
 if err!=nil || !sameTreeFile(info,current){return NativeSealedPayload{},deny}
 root:=filepath.Join(parent,name)
 if os.Mkdir(root,0700)!=nil || syncSealedDir(parent)!=nil{return NativeSealedPayload{},deny}
 names:=make([]string,0,m.EntryCount())
 for n:=range m.entries{names=append(names,n)}
 sort.Strings(names)
 for _,n:=range names{
  if ctx.Err()!=nil{return NativeSealedPayload{},deny}
  if m.entries[n].dir && os.Mkdir(filepath.Join(root,filepath.FromSlash(n)),0700)!=nil{return NativeSealedPayload{},deny}
 }
 gz,err:=gzip.NewReader(bytes.NewReader(raw))
 if err!=nil{return NativeSealedPayload{},deny}
 defer gz.Close()
 tr:=tar.NewReader(gz)
 written:=make(map[string]bool)
 for{
  if ctx.Err()!=nil{return NativeSealedPayload{},deny}
  h,err:=tr.Next();if err==io.EOF{break}
  if err!=nil{return NativeSealedPayload{},deny}
  n,ok:=manifestName(h.Name,h.Typeflag==tar.TypeDir)
  if !ok{return NativeSealedPayload{},deny}
  if n==""{continue}
  e,ok:=m.entries[n];if !ok{return NativeSealedPayload{},deny}
  if e.dir || e.link!=""{continue}
  if written[n]{return NativeSealedPayload{},deny}
  f,err:=os.OpenFile(filepath.Join(root,filepath.FromSlash(n)),os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
  if err!=nil{return NativeSealedPayload{},deny}
  hash:=sha256.New()
  count,copyErr:=io.Copy(io.MultiWriter(f,hash),tr)
  mode:=os.FileMode(0444);if e.executable{mode=0555}
  if copyErr==nil && (count!=e.size || hex.EncodeToString(hash.Sum(nil))!=e.digest){copyErr=deny}
  if copyErr==nil{copyErr=f.Chmod(mode)}
  if copyErr==nil{copyErr=f.Sync()}
  closeErr:=f.Close()
  if copyErr!=nil || closeErr!=nil{return NativeSealedPayload{},deny}
  written[n]=true
 }
 for _,n:=range names{
  if ctx.Err()!=nil{return NativeSealedPayload{},deny}
  e:=m.entries[n]
  if e.link!=""{
   if os.Symlink(e.link,filepath.Join(root,filepath.FromSlash(n)))!=nil{return NativeSealedPayload{},deny}
  }else if !e.dir && !written[n]{return NativeSealedPayload{},deny}
 }
 sort.Slice(names,func(i,j int)bool{
  a,b:=strings.Count(names[i],"/"),strings.Count(names[j],"/")
  if a!=b{return a>b};return names[i]<names[j]
 })
 for _,n:=range names{
  if ctx.Err()!=nil{return NativeSealedPayload{},deny}
  if m.entries[n].dir{
   d:=filepath.Join(root,filepath.FromSlash(n))
   if os.Chmod(d,0555)!=nil || syncSealedDir(d)!=nil{return NativeSealedPayload{},deny}
  }
 }
 if os.Chmod(root,0555)!=nil || syncSealedDir(root)!=nil ||
  syncSealedDir(parent)!=nil || verifyRunnerTree(ctx,m,root,uid,true)!=nil{return NativeSealedPayload{},deny}
 if owner!=nil{
  if createNativeLayoutPlaceholders(ctx,root,*owner,versionOnly)!=nil ||
   verifyRunnerTreeLayoutKind(ctx,m,root,uid,true,owner,false,versionOnly)!=nil || syncSealedDir(parent)!=nil{return NativeSealedPayload{},deny}
 }
 return NativeSealedPayload{Entries:m.EntryCount(),ListenerSHA:m.ListenerDigest()},nil
}
