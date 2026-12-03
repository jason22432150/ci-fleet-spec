//go:build darwin || linux

package poc

import (
 "archive/tar"
 "bytes"
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "io"
 "io/fs"
 "os"
 "path/filepath"
 "syscall"
 "testing"
)

// Entire experiment exists only in the test binary. The fixed archive
// has inert text instead of Runner binaries, and fixed noncredential
// markers. No production verifier exceptions, ACL grants or execution.
const nativeJITSyntheticTreeRoot="runtime-tree-synthetic"
const nativeJITSyntheticTreeSlot="p00-jit-synthetic-tree-completion"
const nativeJITSyntheticTreeProtocol="native-jit-synthetic-tree-completion-v1"

func nativeSyntheticTreeRecord(b NativeJobBinding,owner nativeRuntimeOwner,pin RunnerPackage,m *RunnerTreeManifest)([]byte,error){
 if _,err:=encodeNativeJITInitialization(b,owner);err!=nil||m==nil||
  b.ListenerSHA!=m.ListenerDigest()||!nativeBindingDigest.MatchString(pin.SHA256)||
  pin.Size<=0||!nativeRuntimeNamespaceClear(m){return nil,errors.New("synthetic tree identity invalid")}
 return json.Marshal(struct{
  Protocol string `json:"protocol"`
  Binding NativeJobBinding `json:"binding"`
  RunnerUID int `json:"runner_uid"`
  RunnerGID int `json:"runner_gid"`
  ArchiveSHA string `json:"archive_sha256"`
  ArchiveSize int64 `json:"archive_size"`
  ManifestEntries int `json:"manifest_entries"`
  SyntheticOnly bool `json:"synthetic_only"`
  LiveLaunchEnabled bool `json:"live_launch_enabled"`
 }{nativeJITSyntheticTreeProtocol,b,owner.uid,owner.gid,pin.SHA256,pin.Size,m.EntryCount(),true,false})
}

func verifyNativeSyntheticRuntimeTree(ctx context.Context,base string,b NativeJobBinding,owner nativeRuntimeOwner,m *RunnerTreeManifest)error{
 deny:=errors.New("synthetic runtime tree not verified")
 uid,gid:=os.Geteuid(),os.Getegid()
 baseInfo,ok:=nativeJITInitializationDirectory(base,uid)
 if !ok||ctx.Err()!=nil||!b.Valid()||!nativeRuntimeNamespaceClear(m)||b.ListenerSHA!=m.ListenerDigest(){return deny}
 evidence:=filepath.Join(base,"evidence")
 if observeNativeJITInitialization(ctx,evidence,b,owner,uid)!=nativeJITInitializationReserved{return deny}
 root:=filepath.Join(base,nativeJITSyntheticTreeRoot)
 rootInfo,ok:=nativeJITInitializationDirectory(root,uid)
 if !ok{return deny}
 // Start from immutable manifest and add only the five fixed entries.
 // Do not modify the manifest or make it acceptable to old verifiers.
 expected:=make(map[string]runnerTreeEntry,len(m.entries)+5)
 for name,e:=range m.entries{expected[name]=e}
 for _,item:=range nativeJITSyntheticSeedFiles{
  digest:=sha256.Sum256([]byte(item.body))
  expected[item.name]=runnerTreeEntry{size:int64(len(item.body)),digest:hex.EncodeToString(digest[:])}
 }
 expected["_work"]=runnerTreeEntry{dir:true}
 expected["_diag"]=runnerTreeEntry{dir:true}
 valid:=func(name string,i os.FileInfo,e runnerTreeEntry)bool{
  if i==nil{return false}
  if _,ok:=m.entries[name];ok{return sealedTreeMetadataReason(i,uid,e)==""}
  st,ok:=i.Sys().(*syscall.Stat_t)
  if !ok||int(st.Uid)!=uid||int(st.Gid)!=gid{return false}
  if e.dir{return i.Mode()==os.ModeDir|0700}
  return i.Mode()==0600&&st.Nlink==1&&i.Size()==e.size
 }
 seen:=make(map[string]os.FileInfo,len(expected))
 err:=filepath.WalkDir(root,func(path string,d fs.DirEntry,walkErr error)error{
  if walkErr!=nil||ctx.Err()!=nil{return deny}
  if path==root{return nil}
  rel,err:=filepath.Rel(root,path)
  if err!=nil{return deny}
  name:=filepath.ToSlash(rel)
  e,ok:=expected[name]
  if !ok{return deny}
  before,err:=os.Lstat(path)
  if err!=nil||!valid(name,before,e){return deny}
  if e.link!=""{
   target,err:=os.Readlink(path)
   if err!=nil||target!=e.link{return deny}
  }else{
   canonical,err:=filepath.EvalSymlinks(path)
   if err!=nil||canonical!=path{return deny}
   if !e.dir{
    fd,err:=syscall.Open(path,syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0)
    if err!=nil{return deny}
    f:=os.NewFile(uintptr(fd),path)
    opened,err:=f.Stat()
    if err!=nil||!valid(name,opened,e)||!sameTreeFile(before,opened){_ = f.Close();return deny}
    h:=sha256.New()
    n,readErr:=io.Copy(h,io.LimitReader(f,e.size+1))
    after,statErr:=f.Stat()
    closeErr:=f.Close()
    if readErr!=nil||statErr!=nil||closeErr!=nil||n!=e.size||hex.EncodeToString(h.Sum(nil))!=e.digest||
     !valid(name,after,e)||!sameTreeFile(opened,after){return deny}
   }
  }
  current,err:=os.Lstat(path)
  if err!=nil||!valid(name,current,e)||!sameTreeFile(before,current){return deny}
  seen[name]=current
  return nil
 })
 if err!=nil||len(seen)!=len(expected){return deny}
 for name,e:=range expected{
  path:=filepath.Join(root,filepath.FromSlash(name))
  current,err:=os.Lstat(path)
  if err!=nil||!valid(name,current,e)||!sameTreeFile(seen[name],current){return deny}
  if e.link!=""{target,err:=os.Readlink(path);if err!=nil||target!=e.link{return deny}}
  if name=="_work"||name=="_diag"{
   entries,err:=os.ReadDir(path);if err!=nil||len(entries)!=0{return deny}
  }
 }
 for _,d:=range []struct{path string;before os.FileInfo}{{base,baseInfo},{root,rootInfo}}{
  after,ok:=nativeJITInitializationDirectory(d.path,uid)
  if !ok||!sameTreeFile(d.before,after){return deny}
 }
 if ctx.Err()!=nil||observeNativeJITInitialization(ctx,evidence,b,owner,uid)!=nativeJITInitializationReserved{return deny}
 return nil
}

// The completion record is only emitted by the fresh synthetic attempt
// after the complete payload/configuration tree has been verified.
func initializeNativeSyntheticRuntimeTree(ctx context.Context,base string,b NativeJobBinding,owner nativeRuntimeOwner,raw []byte,pin RunnerPackage,m *RunnerTreeManifest,afterWrite func(int))error{
 deny:=errors.New("synthetic runtime initialization failed; retain fixture")
 data,err:=nativeSyntheticTreeRecord(b,owner,pin,m)
 if err!=nil||ctx.Err()!=nil{return deny}
 uid:=os.Geteuid()
 before,ok:=nativeJITInitializationDirectory(base,uid)
 if !ok{return deny}
 evidence,root:=filepath.Join(base,"evidence"),filepath.Join(base,nativeJITSyntheticTreeRoot)
 if _,err:=os.Lstat(root);!os.IsNotExist(err){return deny}
 if _,err:=os.Lstat(filepath.Join(evidence,nativeJITSyntheticTreeSlot));!os.IsNotExist(err){return deny}
 if reserveNativeJITInitialization(ctx,evidence,b,owner,uid)!=nil{return deny}
 actual:=nativeRuntimeOwner{uid,os.Getegid()}
 got,err:=materializeNativeVersionOnly(ctx,base,nativeJITSyntheticTreeRoot,bytes.NewReader(raw),pin,uid,actual)
 if err!=nil||got.Entries!=m.EntryCount()||got.ListenerSHA!=b.ListenerSHA||
  verifyNativeVersionOnlyTree(ctx,m,root,uid,actual,false)!=nil{return deny}
 rootInfo,ok:=nativeJITInitializationDirectory(root,uid)
 if !ok{return deny}
 for i,item:=range nativeJITSyntheticSeedFiles{
  if ctx.Err()!=nil||observeNativeJITInitialization(ctx,evidence,b,owner,uid)!=nativeJITInitializationReserved{return deny}
  current,ok:=nativeJITInitializationDirectory(root,uid)
  if !ok||!os.SameFile(rootInfo,current){return deny}
  f,err:=os.OpenFile(filepath.Join(root,item.name),os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
  if err!=nil{return deny}
  n,writeErr:=io.WriteString(f,item.body)
  if writeErr==nil&&n!=len(item.body){writeErr=deny}
  if writeErr==nil{writeErr=f.Chmod(0600)}
  if writeErr==nil{writeErr=f.Sync()}
  closeErr:=f.Close()
  if writeErr!=nil||closeErr!=nil||syncSealedDir(root)!=nil{return deny}
  if afterWrite!=nil{afterWrite(i+1)}
 }
 after,ok:=nativeJITInitializationDirectory(base,uid)
 if !ok||!os.SameFile(before,after)||ctx.Err()!=nil{return deny}
 check:=func()error{return verifyNativeSyntheticRuntimeTree(ctx,base,b,owner,m)}
 return recordNativeSyntheticCompletionKind(ctx,base,nativeJITSyntheticTreeSlot,data,check)
}

func TestNativeJITSyntheticRuntimeTree(t *testing.T){
 raw:=listenerFixtureArchive(t,[]listenerTarFixture{
  {listenerArchivePath,tar.TypeReg,"listener",0755},
  {"other",tar.TypeReg,"data",0644},
  {"alias",tar.TypeSymlink,"",0755},
 })
 sum:=sha256.Sum256(raw)
 pin:=RunnerPackage{Size:int64(len(raw)),SHA256:hex.EncodeToString(sum[:])}
 m,err:=deriveRunnerManifest(bytes.NewReader(raw),pin);if err!=nil{t.Fatal("synthetic manifest")}
 binding:=NativeJobBinding{RepositoryID:appSandboxID,SetID:7,RunID:99,RequestID:42,RunnerID:5,
  Label:"ci-fleet-p00-job-0123456789abcdef01234567",Commit:jobTestSHA,
  Stage:"p00-job-stage.Abc12345",ListenerSHA:m.ListenerDigest()}
 owner:=nativeRuntimeOwner{502,20}
 for _,name:=range []string{"valid","bad pin","cancel after first","cancel after all","payload changed","payload mode","link changed","config changed","config symlink","config hard link","missing config","extra entry","work nonempty","diag nonempty","completion missing","completion wrong protocol","intent changed","publication present","wrong archive expectation","wrong listener"}{t.Run(name,func(t *testing.T){
  base,err:=filepath.EvalSymlinks(t.TempDir());if err!=nil{t.Fatal("fixture")}
  if os.Chmod(base,0700)!=nil{t.Fatal("fixture mode")}
  root,evidence:=filepath.Join(base,nativeJITSyntheticTreeRoot),filepath.Join(base,"evidence")
  if os.Mkdir(evidence,0700)!=nil{t.Fatal("evidence fixture")}
  t.Cleanup(func(){_ = os.Chmod(root,0700);_ = os.Chmod(filepath.Join(root,"bin"),0700)})
  ctx,cancel:=context.WithCancel(context.Background());defer cancel()
  b,p:=binding,pin
  if name=="bad pin"{p.Size++}
  initErr:=initializeNativeSyntheticRuntimeTree(ctx,base,b,owner,raw,p,m,func(n int){
   if (name=="cancel after first"&&n==1)||(name=="cancel after all"&&n==3){cancel()}
  })
  slot:=filepath.Join(evidence,nativeJITSyntheticTreeSlot)
  record:=filepath.Join(slot,"completion.json")
  observe:=func()error{
   data,err:=nativeSyntheticTreeRecord(b,owner,p,m);if err!=nil{return err}
   return verifyNativeSyntheticCompletionKind(context.Background(),base,nativeJITSyntheticTreeSlot,data,func()error{return verifyNativeSyntheticRuntimeTree(context.Background(),base,b,owner,m)})
  }
  if name=="bad pin"||name=="cancel after first"||name=="cancel after all"{
   if initErr==nil||observe()==nil{t.Fatal("incomplete accepted")}
   if _,err:=os.Lstat(slot);!os.IsNotExist(err){t.Fatal("unexpected completion")}
   if observeNativeJITInitialization(context.Background(),evidence,b,owner,os.Geteuid())!=nativeJITInitializationReserved{t.Fatal("intent not retained")}
   if initializeNativeSyntheticRuntimeTree(context.Background(),base,b,owner,raw,pin,m,nil)==nil{t.Fatal("replay accepted")}
   return
  }
  if initErr!=nil||observe()!=nil{t.Fatal("full synthetic initialization not verified")}
  actual:=nativeRuntimeOwner{os.Geteuid(),os.Getegid()}
  if verifyNativeVersionOnlyTree(ctx,m,root,actual.uid,actual,false)==nil||
   verifyRunnerTreeLayout(ctx,m,root,actual.uid,true,&actual)==nil||
   verifyRunnerTree(ctx,m,root,actual.uid,true)==nil||
   verifyNativeJITSyntheticCompletion(ctx,base,b,owner)==nil{t.Fatal("old layout accepted")}
  if initializeNativeSyntheticRuntimeTree(ctx,base,b,owner,raw,p,m,nil)==nil{t.Fatal("replay accepted")}
  file:=filepath.Join(root,".credentials")
  switch name{
  case "valid":return
  case "payload changed":
   path:=filepath.Join(root,"other");if os.Chmod(path,0600)!=nil||os.WriteFile(path,[]byte("xxxx"),0600)!=nil||os.Chmod(path,0444)!=nil{t.Fatal("fixture")}
  case "payload mode":if os.Chmod(filepath.Join(root,"other"),0644)!=nil{t.Fatal("fixture")}
  case "link changed":
   path:=filepath.Join(root,"alias");if os.Remove(path)!=nil||os.Symlink("bin/Runner.Listener",path)!=nil{t.Fatal("fixture")}
  case "config changed":if os.WriteFile(file,[]byte("changed"),0600)!=nil{t.Fatal("fixture")}
  case "config symlink":if os.Remove(file)!=nil||os.Symlink("other",file)!=nil{t.Fatal("fixture")}
  case "config hard link":if os.Link(file,filepath.Join(base,"hardlink"))!=nil{t.Fatal("fixture")}
  case "missing config":if os.Remove(file)!=nil{t.Fatal("fixture")}
  case "extra entry":if os.WriteFile(filepath.Join(root,"extra"),nil,0600)!=nil{t.Fatal("fixture")}
  case "work nonempty","diag nonempty":
   dir:="_work";if name=="diag nonempty"{dir="_diag"}
   if os.WriteFile(filepath.Join(root,dir,"extra"),nil,0600)!=nil{t.Fatal("fixture")}
  case "completion missing":if os.Remove(record)!=nil{t.Fatal("fixture")}
  case "completion wrong protocol":
   old,err:=encodeNativeJITSyntheticCompletion(b,owner);if err!=nil||os.WriteFile(record,old,0600)!=nil{t.Fatal("fixture")}
  case "intent changed":if os.WriteFile(filepath.Join(evidence,nativeJITInitializationSlot,"intent.json"),[]byte("{}"),0600)!=nil{t.Fatal("fixture")}
  case "publication present":if os.Mkdir(filepath.Join(evidence,nativeRuntimePublicationSlot),0700)!=nil{t.Fatal("fixture")}
  case "wrong archive expectation":p.Size++
  case "wrong listener":b.ListenerSHA=hex.EncodeToString(make([]byte,32))
  }
  if observe()==nil{t.Fatal("invalid full tree accepted")}
 })}
}
