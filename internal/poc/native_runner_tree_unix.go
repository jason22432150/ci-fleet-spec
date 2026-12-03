//go:build darwin || linux

package poc

import (
 "context"
 "crypto/sha256"
 "encoding/hex"
 "fmt"
 "sort"
 "io"
 "io/fs"
 "os"
 "path/filepath"
 "syscall"
)

// Fixed metadata reasons; no paths, file contents or system errors.
func runnerTreeMetadataReason(info os.FileInfo,uid int,e runnerTreeEntry)string{
 if info==nil{return "metadata unavailable"}
 st,ok:=info.Sys().(*syscall.Stat_t)
 if !ok{return "owner metadata unavailable"}
 if int(st.Uid)!=uid{return "owner mismatch"}
 if e.link!=""{
  if info.Mode()&os.ModeType!=os.ModeSymlink{return "expected symbolic link"}
  if st.Nlink!=1{return "symbolic link count mismatch"}
  return ""
 }
 if e.dir{
  if !info.IsDir() || info.Mode()&os.ModeType!=os.ModeDir{return "expected directory"}
 }else if !info.Mode().IsRegular(){return "expected regular file"}
 if info.Mode()&0022!=0{return "group or world writable"}
 if info.Mode().Perm()&0400==0{return "owner read permission missing"}
 if info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky)!=0{return "special permission bits"}
 if e.dir{
  if info.Mode()&0100==0{return "directory search permission missing"}
  return ""
 }
 if st.Nlink!=1{return "regular file link count mismatch"}
 if info.Size()!=e.size{return "file size mismatch"}
 if (info.Mode()&0100!=0)!=e.executable{return "owner execute permission mismatch"}
 return ""
}
func runnerTreeMetadata(info os.FileInfo,uid int,e runnerTreeEntry)bool{
 return runnerTreeMetadataReason(info,uid,e)==""
}
func sameTreeFile(a,b os.FileInfo)bool{
 return a!=nil && b!=nil && os.SameFile(a,b) && a.Mode()==b.Mode() &&
  a.Size()==b.Size() && a.ModTime().Equal(b.ModTime())
}
// Exact read-only pinned payload comparison plus a bounded, metadata-only
// exception for the Listener preparation _diag. All other extras denied.
// No following links, extraction or process start. This is an observation, not an immutable tree
// or descriptor-relative launch fence. Never execute staged files as root.
func VerifyNativeRunnerTree(ctx context.Context,m *RunnerTreeManifest,root string,uid int)error{
 return verifyRunnerTree(ctx,m,root,uid,false)
}

// The sealed snapshot has exact read-only modes and no generated extras.
func sealedTreeMetadataReason(info os.FileInfo,uid int,e runnerTreeEntry)string{
 if reason:=runnerTreeMetadataReason(info,uid,e);reason!=""{return reason}
 if e.link!=""{return ""}
 mode:=os.FileMode(0444)
 if e.dir || e.executable{mode=0555}
 if info.Mode().Perm()!=mode{return "sealed payload mode mismatch"}
 return ""
}
func verifyRunnerTree(ctx context.Context,m *RunnerTreeManifest,root string,uid int,sealed bool)error{
 return verifyRunnerTreeLayout(ctx,m,root,uid,sealed,nil)
}

func verifyRunnerTreeLayout(ctx context.Context,m *RunnerTreeManifest,root string,uid int,sealed bool,owner *nativeRuntimeOwner)error{
 return verifyRunnerTreeLayoutPolicy(ctx,m,root,uid,sealed,owner,false)
}

// Only the credential-free version probe may accept bounded metadata-only
// Runner logs in an otherwise exact sealed runtime. The live prelaunch
// verifier always requires empty placeholders.
func verifyRunnerTreeLayoutPolicy(ctx context.Context,m *RunnerTreeManifest,root string,uid int,sealed bool,owner *nativeRuntimeOwner,versionDiag bool)error{
 return verifyRunnerTreeLayoutKind(ctx,m,root,uid,sealed,owner,versionDiag,false)
}

// No JIT configuration files are permitted, even empty ones. The only
// post-version exception is the existing bounded metadata-only _diag.
func verifyNativeVersionOnlyTree(ctx context.Context,m *RunnerTreeManifest,root string,uid int,owner nativeRuntimeOwner,postVersion bool)error{
 return verifyRunnerTreeLayoutKind(ctx,m,root,uid,true,&owner,postVersion,true)
}

func verifyRunnerTreeLayoutKind(ctx context.Context,m *RunnerTreeManifest,root string,uid int,sealed bool,owner *nativeRuntimeOwner,versionDiag,versionOnly bool)error{
 metadata:=runnerTreeMetadataReason
 if sealed{metadata=sealedTreeMetadataReason}
 valid:=func(info os.FileInfo,uid int,e runnerTreeEntry)bool{return metadata(info,uid,e)==""}
 fail:=func(reason string)error{return fmt.Errorf("runner package tree not verified: %s; retain stage",reason)}
 // One-based index in sorted manifest, not archive entry number.
 names:=[]string{}
 if m!=nil{for name:=range m.entries{names=append(names,name)}}
 sort.Strings(names)
 entryFail:=func(name,reason string)error{
  return fmt.Errorf("runner package tree not verified: %s (manifest_index=%d); retain stage",reason,sort.SearchStrings(names,name)+1)
 }
 if (versionOnly && (owner==nil || !sealed)) ||
  (versionDiag && (owner==nil || !sealed || owner.uid<=0)) ||
  (owner!=nil && (!sealed || !owner.valid() || !nativeRuntimeNamespaceClear(m))) ||
  m==nil || m.EntryCount()==0 || uid<0 || (!sealed && uid==0) || ctx.Err()!=nil ||
  !filepath.IsAbs(root) || filepath.Clean(root)!=root{return fail("invalid input or cancelled")}
 canonical,err:=filepath.EvalSymlinks(root)
 if err!=nil || canonical!=root{return fail("root path not canonical")}
 rootInfo,err:=os.Lstat(root)
 if err!=nil{return fail("root metadata unavailable")}
 rootMetadata:=metadata
 if owner!=nil{rootMetadata=runnerTreeMetadataReason}
 if reason:=rootMetadata(rootInfo,uid,runnerTreeEntry{dir:true});reason!=""{return fail("root "+reason)}
 if sealed && owner==nil{if rootInfo.Mode()!=os.ModeDir|0555{return fail("sealed root mode mismatch")}}else if rootInfo.Mode()!=os.ModeDir|0700{return fail("root mode is not 0700")}
 seen:=make(map[string]os.FileInfo)
 var diag *nativeDiagSnapshot
 runtimeSeen:=map[string]os.FileInfo{}
 err=filepath.WalkDir(root,func(p string,d fs.DirEntry,walkErr error)error{
  if walkErr!=nil{return fail("directory walk failed")};if ctx.Err()!=nil{return fail("cancelled")}
  if p==root{return nil}
  rel,err:=filepath.Rel(root,p);if err!=nil{return fail("relative path failed")}
  name:=filepath.ToSlash(rel)
  e,ok:=m.entries[name];if !ok{
   if owner!=nil && nativeLayoutPlaceholder(name,versionOnly){
    info,err:=os.Lstat(p)
    if err!=nil{return fail("runtime placeholder invalid")}
    if versionDiag && name==nativeDiagName{
     st,ok:=info.Sys().(*syscall.Stat_t)
     if !ok || int(st.Gid)!=owner.gid{return fail("runtime diagnostic group mismatch")}
     diag,err=inspectNativePreparationDiag(ctx,p,owner.uid)
     if err!=nil{return err}
    }else if !validNativeRuntimePlaceholder(p,name,info,*owner){return fail("runtime placeholder invalid")}
    runtimeSeen[name]=info
    if d.IsDir(){return filepath.SkipDir}
    return nil
   }
   if !sealed && name==nativeDiagName{
    if !d.IsDir() || diag!=nil{return fail("unexpected or unsafe preparation _diag metadata")}
    snapshot,err:=inspectNativePreparationDiag(ctx,p,uid)
    if err!=nil{return err}
    diag=snapshot
    return filepath.SkipDir
   }
   return fail("unexpected extra entry")
  }
  info,err:=os.Lstat(p)
  if err!=nil{return entryFail(name,"entry metadata unavailable")}
  if reason:=metadata(info,uid,e);reason!=""{return entryFail(name,reason)}
  if e.link!=""{
   // WalkDir and Lstat do not follow the final link. Verify its exact
   // text; target content is checked at its own manifest path.
   target,err:=os.Readlink(p);if err!=nil || target!=e.link{return entryFail(name,"symbolic link text mismatch")}
  }else{
   canon,err:=filepath.EvalSymlinks(p)
   if err!=nil || canon!=p{return entryFail(name,"entry path not canonical")}
  }
  if !e.dir && e.link==""{
   fd,err:=syscall.Open(p,syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0)
   if err!=nil{return entryFail(name,"regular file open failed")}
   f:=os.NewFile(uintptr(fd),p);defer f.Close()
   before,err:=f.Stat()
   if err!=nil || !valid(before,uid,e) || !sameTreeFile(info,before){return entryFail(name,"file identity changed before read")}
   hash:=sha256.New()
   n,err:=io.Copy(hash,io.LimitReader(f,e.size+1))
   if err!=nil || n!=e.size || hex.EncodeToString(hash.Sum(nil))!=e.digest{return entryFail(name,"file content mismatch")}
   after,err:=f.Stat()
   if err!=nil || !valid(after,uid,e) || !sameTreeFile(before,after){return entryFail(name,"file identity changed during read")}
  }
  current,err:=os.Lstat(p)
  if err!=nil || !valid(current,uid,e) || !sameTreeFile(info,current){return entryFail(name,"entry identity changed")}
  seen[name]=info
  return nil
 })
 if err!=nil{return err}
 if len(seen)!=len(m.entries){
  for _,name:=range names{if _,ok:=seen[name];!ok{return entryFail(name,"missing manifest entry")}}
  return fail("entry count mismatch")
 }
 for _,name:=range names{
  info:=seen[name]
  if ctx.Err()!=nil{return fail("cancelled")}
  current,err:=os.Lstat(filepath.Join(root,filepath.FromSlash(name)))
  e:=m.entries[name]
  if err!=nil || !valid(current,uid,e) || !sameTreeFile(info,current){return entryFail(name,"entry identity changed")}
  if e.link!=""{
   target,err:=os.Readlink(filepath.Join(root,filepath.FromSlash(name)))
   if err!=nil || target!=e.link{return entryFail(name,"symbolic link changed on final check")}
  }
 }
 if owner!=nil{
  if len(runtimeSeen)!=len(nativeLayoutPlaceholders(versionOnly)){return fail("runtime placeholder missing")}
  for _,name:=range nativeLayoutPlaceholders(versionOnly){
   path:=filepath.Join(root,name)
   info,err:=os.Lstat(path)
   if versionDiag && name==nativeDiagName{
    if err!=nil || !sameTreeFile(runtimeSeen[name],info){return fail("runtime diagnostic changed")}
    continue
   }
   if err!=nil || !validNativeRuntimePlaceholder(path,name,info,*owner) || !sameTreeFile(runtimeSeen[name],info){
    return fail("runtime placeholder changed")
   }
  }
 }
 if diag!=nil{
  diagUID:=uid
  if versionDiag{diagUID=owner.uid}
  current,err:=inspectNativePreparationDiag(ctx,filepath.Join(root,nativeDiagName),diagUID)
  if err!=nil || !sameNativeDiag(diag,current){return fail("preparation _diag changed during check")}
 }
 after,err:=os.Lstat(root)
 if err!=nil || !sameTreeFile(rootInfo,after) || ctx.Err()!=nil{return fail("root changed or cancelled")}
 return nil
}
