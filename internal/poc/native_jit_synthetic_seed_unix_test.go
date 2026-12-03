//go:build darwin || linux

package poc

import (
 "bytes"
 "context"
 "errors"
 "io"
 "os"
 "path/filepath"
 "strings"
 "sync"
 "syscall"
 "testing"
)

// These helpers deliberately exist ONLY in the test binary. Fixed inert
// bytes, not valid Runner settings or credential material. No real Runner
// package, executable, arbitrary payload input or production path.
const nativeJITSyntheticRoot="runtime-synthetic"
var nativeJITSyntheticSeedFiles=[...]struct{name,body string}{
 {".runner","{\"synthetic_fixture\":\"runner-settings-only\"}\n"},
 {".credentials","{\"synthetic_fixture\":\"no-credential\"}\n"},
 {".credentials_rsaparams","{\"synthetic_fixture\":\"no-private-key\"}\n"},
}

func verifyNativeJITSyntheticSeed(ctx context.Context,base string,b NativeJobBinding,owner nativeRuntimeOwner)error{
 deny:=errors.New("synthetic initialization bytes not verified")
 uid,gid:=os.Geteuid(),os.Getegid()
 baseInfo,ok:=nativeJITInitializationDirectory(base,uid)
 if !ok||ctx.Err()!=nil{return deny}
 evidence:=filepath.Join(base,"evidence")
 if observeNativeJITInitialization(ctx,evidence,b,owner,uid)!=nativeJITInitializationReserved{return deny}
 root:=filepath.Join(base,nativeJITSyntheticRoot)
 rootInfo,ok:=nativeJITInitializationDirectory(root,uid)
 if !ok{return deny}
 entries,err:=os.ReadDir(root)
 if err!=nil||len(entries)!=len(nativeJITSyntheticSeedFiles){return deny}
 valid:=func(info os.FileInfo,size int64)bool{
  if info==nil||info.Mode()!=0600||info.Size()!=size{return false}
  st,ok:=info.Sys().(*syscall.Stat_t)
  return ok&&int(st.Uid)==uid&&int(st.Gid)==gid&&st.Nlink==1
 }
 seen:=map[string]os.FileInfo{}
 for _,item:=range nativeJITSyntheticSeedFiles{
  if ctx.Err()!=nil{return deny}
  path:=filepath.Join(root,item.name)
  size:=int64(len(item.body))
  before,err:=os.Lstat(path)
  if err!=nil||!valid(before,size){return deny}
  fd,err:=syscall.Open(path,syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0)
  if err!=nil{return deny}
  f:=os.NewFile(uintptr(fd),path)
  opened,statErr:=f.Stat()
  if statErr!=nil||!valid(opened,size)||!sameTreeFile(before,opened){_ = f.Close();return deny}
  data,readErr:=io.ReadAll(io.LimitReader(f,size+1))
  after,statErr:=f.Stat()
  closeErr:=f.Close()
  current,pathErr:=os.Lstat(path)
  if readErr!=nil||statErr!=nil||closeErr!=nil||pathErr!=nil||
   !bytes.Equal(data,[]byte(item.body))||!valid(after,size)||!valid(current,size)||
   !sameTreeFile(opened,after)||!sameTreeFile(opened,current){return deny}
  seen[item.name]=current
 }
 for _,item:=range nativeJITSyntheticSeedFiles{
  current,err:=os.Lstat(filepath.Join(root,item.name))
  if err!=nil||!valid(current,int64(len(item.body)))||!sameTreeFile(seen[item.name],current){return deny}
 }
 for _,d:=range []struct{path string;before os.FileInfo}{{base,baseInfo},{root,rootInfo}}{
  after,ok:=nativeJITInitializationDirectory(d.path,uid)
  if !ok||!sameTreeFile(d.before,after){return deny}
 }
 if ctx.Err()!=nil||observeNativeJITInitialization(ctx,evidence,b,owner,uid)!=nativeJITInitializationReserved{return deny}
 return nil
}

// A fresh fixture is consumed before ANY config write. The test callback
// only injects cancellation after a completed file write. No resume,
// cleanup, real secret, or assertion of containment. All existing partial
// state remains until the surrounding disposable test is torn down.
func writeNativeJITSyntheticSeed(ctx context.Context,base string,b NativeJobBinding,owner nativeRuntimeOwner,afterWrite func(int))error{
 deny:=errors.New("synthetic initialization failed; retain reservation")
 uid:=os.Geteuid()
 before,ok:=nativeJITInitializationDirectory(base,uid)
 if !ok||ctx.Err()!=nil{return deny}
 evidence:=filepath.Join(base,"evidence")
 root:=filepath.Join(base,nativeJITSyntheticRoot)
 if _,err:=os.Lstat(root);!os.IsNotExist(err){return deny}
 if reserveNativeJITInitialization(ctx,evidence,b,owner,uid)!=nil{return deny}
 if ctx.Err()!=nil||os.Mkdir(root,0700)!=nil||os.Chmod(root,0700)!=nil||syncSealedDir(base)!=nil{return deny}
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
 if !ok||!os.SameFile(before,after)||ctx.Err()!=nil||verifyNativeJITSyntheticSeed(ctx,base,b,owner)!=nil{return deny}
 if recordNativeJITSyntheticCompletion(ctx,base,b,owner)!=nil{return deny}
 return nil
}

func TestNativeJITSyntheticSeed(t *testing.T){
 b:=NativeJobBinding{RepositoryID:appSandboxID,SetID:7,RunID:99,RequestID:42,RunnerID:5,
  Label:"ci-fleet-p00-job-0123456789abcdef01234567",Commit:jobTestSHA,
  Stage:"p00-job-stage.Abc12345",ListenerSHA:strings.Repeat("a",64)}
 // Binding identity is synthetic; filesystem metadata checks use the
 // actual hosted test user, not a claim of dedicated Intel UID access.
 owner:=nativeRuntimeOwner{502,20}
 for _,name:=range []string{"valid","concurrent","preexisting root","partial intent","published","cancel before","cancel after first","cancel after second","tampered bytes","wrong mode","missing file","extra file","symbolic link","hard link","wrong binding"}{t.Run(name,func(t *testing.T){
  base,err:=filepath.EvalSymlinks(t.TempDir());if err!=nil{t.Fatal("fixture path")}
  if os.Chmod(base,0700)!=nil{t.Fatal("fixture mode")}
  evidence,root:=filepath.Join(base,"evidence"),filepath.Join(base,nativeJITSyntheticRoot)
  if os.Mkdir(evidence,0700)!=nil{t.Fatal("evidence fixture")}
  ctx,cancel:=context.WithCancel(context.Background());defer cancel()
  uid:=os.Geteuid()
  intent:=filepath.Join(evidence,nativeJITInitializationSlot)
  switch name{
  case "preexisting root":if os.Mkdir(root,0700)!=nil{t.Fatal("fixture")}
  case "partial intent":if os.Mkdir(intent,0700)!=nil{t.Fatal("fixture")}
  case "published":if os.Mkdir(filepath.Join(evidence,nativeRuntimePublicationSlot),0700)!=nil{t.Fatal("fixture")}
  case "cancel before":cancel()
  }
  write:=func()error{return writeNativeJITSyntheticSeed(ctx,base,b,owner,func(n int){
   if (name=="cancel after first"&&n==1)||(name=="cancel after second"&&n==2){cancel()}
  })}
  observe:=func(binding NativeJobBinding)error{return verifyNativeJITSyntheticCompletion(context.Background(),base,binding,owner)}
  switch name{
  case "preexisting root","partial intent","published","cancel before":
   if write()==nil||observe(b)==nil{t.Fatal("unsafe initial state accepted")}
   if name=="preexisting root"{
    entries,err:=os.ReadDir(root);if err!=nil||len(entries)!=0{t.Fatal("preexisting root changed")}
   }else if _,err:=os.Lstat(root);!os.IsNotExist(err){t.Fatal("unexpected root created")}
   if name!="partial intent"{
    if _,err:=os.Lstat(intent);!os.IsNotExist(err){t.Fatal("unexpected intent created")}
   }
   return
  case "cancel after first","cancel after second":
   if write()==nil||observe(b)==nil{t.Fatal("partial seed accepted")}
   if observeNativeJITInitialization(context.Background(),evidence,b,owner,uid)!=nativeJITInitializationReserved{t.Fatal("intent not retained")}
   entries,err:=os.ReadDir(root)
   want:=1;if name=="cancel after second"{want=2}
   if err!=nil||len(entries)!=want{t.Fatal("partial files not retained")}
   if writeNativeJITSyntheticSeed(context.Background(),base,b,owner,nil)==nil{t.Fatal("partial replay accepted")}
   entries,err=os.ReadDir(root);if err!=nil||len(entries)!=want{t.Fatal("partial replay changed files")}
   return
  case "concurrent":
   var wg sync.WaitGroup
   wins:=make(chan bool,2)
   for i:=0;i<2;i++{wg.Add(1);go func(){defer wg.Done();if write()==nil{wins<-true}}()}
   wg.Wait();close(wins)
   if len(wins)!=1{t.Fatal("not exactly one seed")}
  default:
   if write()!=nil{t.Fatal("synthetic write failed")}
  }
  if observe(b)!=nil{t.Fatal("complete seed unverified")}
  if writeNativeJITSyntheticSeed(context.Background(),base,b,owner,nil)==nil||observe(b)!=nil{t.Fatal("replay accepted or changed bytes")}
  file:=filepath.Join(root,".credentials")
  switch name{
  case "valid","concurrent":return
  case "tampered bytes":
   data:=[]byte(nativeJITSyntheticSeedFiles[1].body);data[0]='x'
   if os.WriteFile(file,data,0600)!=nil{t.Fatal("fixture")}
  case "wrong mode":if os.Chmod(file,0644)!=nil{t.Fatal("fixture")}
  case "missing file":if os.Remove(file)!=nil{t.Fatal("fixture")}
  case "extra file":if os.WriteFile(filepath.Join(root,"extra"),nil,0600)!=nil{t.Fatal("fixture")}
  case "symbolic link":
   target:=filepath.Join(base,"target")
   if os.Rename(file,target)!=nil||os.Symlink(target,file)!=nil{t.Fatal("fixture")}
  case "hard link":if os.Link(file,filepath.Join(base,"alias"))!=nil{t.Fatal("fixture")}
  case "wrong binding":b.RunnerID++
  }
  if observe(b)==nil||writeNativeJITSyntheticSeed(context.Background(),base,b,owner,nil)==nil{t.Fatal("unsafe seed accepted or replayed")}
 })}
}
