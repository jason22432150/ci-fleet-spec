//go:build darwin || linux

package poc

import (
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "io"
 "os"
 "path/filepath"
 "strings"
 "syscall"
 "testing"
)

// Test-only completion record, deliberately distinct from any future
// live authority. A successful byte observation is not a launch permit.
// The fixed sibling slot leaves the original intent inventory unchanged.
const nativeJITSyntheticCompletionSlot="p00-jit-synthetic-completion"
const nativeJITSyntheticCompletionProtocol="native-jit-synthetic-completion-v1"

func encodeNativeJITSyntheticCompletion(b NativeJobBinding,owner nativeRuntimeOwner)([]byte,error){
 if _,err:=encodeNativeJITInitialization(b,owner);err!=nil{return nil,errors.New("synthetic completion identity invalid")}
 return json.Marshal(struct{
  Protocol string `json:"protocol"`
  Binding NativeJobBinding `json:"binding"`
  RunnerUID int `json:"runner_uid"`
  RunnerGID int `json:"runner_gid"`
  SyntheticOnly bool `json:"synthetic_only"`
  LiveLaunchEnabled bool `json:"live_launch_enabled"`
 }{nativeJITSyntheticCompletionProtocol,b,owner.uid,owner.gid,true,false})
}

// Called only by the successful, same-attempt synthetic initializer.
// An existing completion slot, including a partial record, is consumed.
// No resume, replay, repair, deletion, credential bytes or hashes.
func recordNativeJITSyntheticCompletion(ctx context.Context,base string,b NativeJobBinding,owner nativeRuntimeOwner)error{
 data,err:=encodeNativeJITSyntheticCompletion(b,owner)
 if err!=nil{return err}
 return recordNativeSyntheticCompletionKind(ctx,base,nativeJITSyntheticCompletionSlot,data,func()error{return verifyNativeJITSyntheticSeed(ctx,base,b,owner)})
}

// Test-only shared exclusive record writer. The exact expected record and
// verification closure are supplied by fixed synthetic fixture adapters.
func recordNativeSyntheticCompletionKind(ctx context.Context,base,slotName string,data []byte,check func()error)error{
 deny:=errors.New("synthetic completion denied; retain fixture")
 if len(data)==0||len(data)>4096||check==nil||ctx.Err()!=nil||check()!=nil{return deny}
 evidence:=filepath.Join(base,"evidence")
 uid:=os.Geteuid()
 before,ok:=nativeJITInitializationDirectory(evidence,uid)
 if !ok{return deny}
 slot:=filepath.Join(evidence,slotName)
 if os.Mkdir(slot,0700)!=nil{return deny}
 if os.Chmod(slot,0700)!=nil||syncSealedDir(evidence)!=nil||ctx.Err()!=nil{return deny}
 f,err:=os.OpenFile(filepath.Join(slot,"completion.json"),os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
 if err!=nil{return deny}
 n,writeErr:=f.Write(data)
 if writeErr==nil&&n!=len(data){writeErr=deny}
 if writeErr==nil{writeErr=f.Chmod(0600)}
 if writeErr==nil{writeErr=f.Sync()}
 closeErr:=f.Close()
 if writeErr!=nil||closeErr!=nil||syncSealedDir(slot)!=nil||syncSealedDir(evidence)!=nil{return deny}
 after,ok:=nativeJITInitializationDirectory(evidence,uid)
 if !ok||!os.SameFile(before,after)||verifyNativeSyntheticCompletionKind(ctx,base,slotName,data,check)!=nil{return deny}
 return nil
}

// Read-only observation, requires both exact records and fresh complete
// synthetic bytes. No completion can repair or bypass a partial intent.
func verifyNativeJITSyntheticCompletion(ctx context.Context,base string,b NativeJobBinding,owner nativeRuntimeOwner)error{
 want,err:=encodeNativeJITSyntheticCompletion(b,owner)
 if err!=nil{return err}
 return verifyNativeSyntheticCompletionKind(ctx,base,nativeJITSyntheticCompletionSlot,want,func()error{return verifyNativeJITSyntheticSeed(ctx,base,b,owner)})
}

func verifyNativeSyntheticCompletionKind(ctx context.Context,base,slotName string,want []byte,check func()error)error{
 deny:=errors.New("synthetic completion not verified")
 if len(want)==0||len(want)>4096||check==nil||ctx.Err()!=nil||check()!=nil{return deny}
 uid:=os.Geteuid()
 evidence:=filepath.Join(base,"evidence")
 parent,ok:=nativeJITInitializationDirectory(evidence,uid)
 if !ok{return deny}
 slot:=filepath.Join(evidence,slotName)
 slotInfo,ok:=nativeJITInitializationDirectory(slot,uid)
 if !ok{return deny}
 path:=filepath.Join(slot,"completion.json")
 valid:=func(i os.FileInfo)bool{
  if i==nil||i.Mode()!=0600||i.Size()!=int64(len(want)){return false}
  st,ok:=i.Sys().(*syscall.Stat_t)
  return ok&&int(st.Uid)==uid&&st.Nlink==1
 }
 before,err:=os.Lstat(path)
 if err!=nil||!valid(before){return deny}
 fd,err:=syscall.Open(path,syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0)
 if err!=nil{return deny}
 f:=os.NewFile(uintptr(fd),path);defer f.Close()
 opened,err:=f.Stat()
 if err!=nil||!valid(opened)||!sameTreeFile(before,opened){return deny}
 data,err:=io.ReadAll(io.LimitReader(f,int64(len(want))+1))
 if err!=nil||!bytes.Equal(data,want){return deny}
 after,err:=f.Stat();current,pathErr:=os.Lstat(path)
 if err!=nil||pathErr!=nil||!valid(after)||!valid(current)||!sameTreeFile(opened,after)||!sameTreeFile(opened,current){return deny}
 entries,err:=os.ReadDir(slot)
 if err!=nil||len(entries)!=1||entries[0].Name()!="completion.json"{return deny}
 if check()!=nil{return deny}
 for _,d:=range []struct{path string;before os.FileInfo}{{evidence,parent},{slot,slotInfo}}{
  after,ok:=nativeJITInitializationDirectory(d.path,uid)
  if !ok||!sameTreeFile(d.before,after){return deny}
 }
 current,err=os.Lstat(path)
 if err!=nil||!valid(current)||!sameTreeFile(opened,current)||ctx.Err()!=nil{return deny}
 return nil
}

func TestNativeJITSyntheticCompletion(t *testing.T){
 b:=NativeJobBinding{RepositoryID:appSandboxID,SetID:7,RunID:99,RequestID:42,RunnerID:5,
  Label:"ci-fleet-p00-job-0123456789abcdef01234567",Commit:jobTestSHA,
  Stage:"p00-job-stage.Abc12345",ListenerSHA:strings.Repeat("a",64)}
 owner:=nativeRuntimeOwner{502,20}
 for _,name:=range []string{"valid","cancel after all bytes","partial completion","preexisting completion","missing record","tamper record","record mode","record symlink","record hard link","extra record","wrong binding","wrong owner","payload changed","intent changed","publication present"}{t.Run(name,func(t *testing.T){
  b,owner:=b,owner
  base,err:=filepath.EvalSymlinks(t.TempDir());if err!=nil{t.Fatal("fixture path")}
  if os.Chmod(base,0700)!=nil{t.Fatal("fixture mode")}
  evidence:=filepath.Join(base,"evidence")
  if os.Mkdir(evidence,0700)!=nil{t.Fatal("fixture evidence")}
  slot:=filepath.Join(evidence,nativeJITSyntheticCompletionSlot)
  record:=filepath.Join(slot,"completion.json")
  ctx,cancel:=context.WithCancel(context.Background());defer cancel()
  if name=="preexisting completion"{
   if os.Mkdir(slot,0700)!=nil{t.Fatal("fixture")}
  }
  err=writeNativeJITSyntheticSeed(ctx,base,b,owner,func(n int){
   if name=="cancel after all bytes"&&n==len(nativeJITSyntheticSeedFiles){cancel()}
  })
  observe:=func(b NativeJobBinding,o nativeRuntimeOwner)error{return verifyNativeJITSyntheticCompletion(context.Background(),base,b,o)}
  if name=="cancel after all bytes"||name=="preexisting completion"{
   if err==nil||observe(b,owner)==nil{t.Fatal("incomplete accepted")}
   if verifyNativeJITSyntheticSeed(context.Background(),base,b,owner)!=nil{t.Fatal("expected complete bytes without completion")}
   if writeNativeJITSyntheticSeed(context.Background(),base,b,owner,nil)==nil{t.Fatal("replay accepted")}
   if name=="cancel after all bytes"{
    if _,err:=os.Lstat(slot);!os.IsNotExist(err){t.Fatal("completion unexpectedly created")}
   }else{
    entries,err:=os.ReadDir(slot);if err!=nil||len(entries)!=0{t.Fatal("preexisting completion changed")}
   }
   return
  }
  if err!=nil||observe(b,owner)!=nil{t.Fatal("completion failed")}
  want,err:=encodeNativeJITSyntheticCompletion(b,owner);if err!=nil{t.Fatal("fixture")}
  got,err:=os.ReadFile(record);if err!=nil||!bytes.Equal(got,want){t.Fatal("record mismatch")}
  if recordNativeJITSyntheticCompletion(context.Background(),base,b,owner)==nil{t.Fatal("completion replay accepted")}
  got,err=os.ReadFile(record);if err!=nil||!bytes.Equal(got,want){t.Fatal("record changed on replay")}
  switch name{
  case "valid":return
  case "partial completion","missing record":
   if os.Remove(record)!=nil{t.Fatal("fixture")}
   if name=="partial completion"&&os.WriteFile(record,[]byte("{"),0600)!=nil{t.Fatal("fixture")}
  case "tamper record":if os.WriteFile(record,[]byte("{}"),0600)!=nil{t.Fatal("fixture")}
  case "record mode":if os.Chmod(record,0644)!=nil{t.Fatal("fixture")}
  case "record symlink":
   target:=filepath.Join(base,"target")
   if os.Rename(record,target)!=nil||os.Symlink(target,record)!=nil{t.Fatal("fixture")}
  case "record hard link":if os.Link(record,filepath.Join(base,"alias"))!=nil{t.Fatal("fixture")}
  case "extra record":if os.WriteFile(filepath.Join(slot,"extra"),nil,0600)!=nil{t.Fatal("fixture")}
  case "wrong binding":b.RunnerID++
  case "wrong owner":owner.uid++ // local synthetic identity only
  case "payload changed":
   if os.WriteFile(filepath.Join(base,nativeJITSyntheticRoot,".credentials"),[]byte("changed"),0600)!=nil{t.Fatal("fixture")}
  case "intent changed":
   if os.WriteFile(filepath.Join(evidence,nativeJITInitializationSlot,"intent.json"),[]byte("{}"),0600)!=nil{t.Fatal("fixture")}
  case "publication present":if os.Mkdir(filepath.Join(evidence,nativeRuntimePublicationSlot),0700)!=nil{t.Fatal("fixture")}
  }
  // owner is copied per test below, so changes cannot affect another case.
  if observe(b,owner)==nil||recordNativeJITSyntheticCompletion(context.Background(),base,b,owner)==nil||writeNativeJITSyntheticSeed(context.Background(),base,b,owner,nil)==nil{t.Fatal("invalid completion accepted")}
 })}
}
