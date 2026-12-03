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
 "os"
 "path/filepath"
 "sync"
 "testing"
)

// Test-only shared one-shot admission. Existing production entry points
// are not wired to it. This models mutually exclusive workflow selection,
// not a live publication or an authorization/containment mechanism.
const nativeSyntheticAdmissionSlot="p00-synthetic-runtime-admission"
const nativeSyntheticReadySlot="p00-synthetic-publication-review"
const nativeSyntheticLegacyPath="legacy-reservation"
const nativeSyntheticSeedPath="initialized-tree"

func nativeSyntheticAdmissionRecord(b NativeJobBinding,owner nativeRuntimeOwner,route,protocol string)([]byte,error){
 if _,err:=encodeNativeJITInitialization(b,owner);err!=nil||
  (route!=nativeSyntheticLegacyPath&&route!=nativeSyntheticSeedPath)||
  (protocol!="native-synthetic-admission-v1"&&protocol!="native-synthetic-publication-review-v1"){
  return nil,errors.New("synthetic admission identity invalid")
 }
 if protocol=="native-synthetic-publication-review-v1"&&route!=nativeSyntheticSeedPath{return nil,errors.New("synthetic review route invalid")}
 return json.Marshal(struct{
  Protocol string `json:"protocol"`
  Binding NativeJobBinding `json:"binding"`
  RunnerUID int `json:"runner_uid"`
  RunnerGID int `json:"runner_gid"`
  Route string `json:"route"`
  SyntheticOnly bool `json:"synthetic_only"`
  LiveLaunchEnabled bool `json:"live_launch_enabled"`
 }{protocol,b,owner.uid,owner.gid,route,true,false})
}

func nativeSyntheticAdmissionBase(ctx context.Context,base string)error{
 deny:=errors.New("synthetic admission boundary unverified")
 uid:=os.Geteuid()
 if ctx.Err()!=nil{return deny}
 if _,ok:=nativeJITInitializationDirectory(base,uid);!ok{return deny}
 if _,ok:=nativeJITInitializationDirectory(filepath.Join(base,"evidence"),uid);!ok{return deny}
 return nil
}

func observeNativeSyntheticAdmission(ctx context.Context,base string,b NativeJobBinding,owner nativeRuntimeOwner,route string)error{
 want,err:=nativeSyntheticAdmissionRecord(b,owner,route,"native-synthetic-admission-v1")
 if err!=nil{return err}
 return verifyNativeSyntheticCompletionKind(ctx,base,nativeSyntheticAdmissionSlot,want,func()error{return nativeSyntheticAdmissionBase(ctx,base)})
}

// Both candidate routes must first consume the same directory. A crash
// leaving a partial record denies both routes. Never remove or resume it.
func claimNativeSyntheticAdmission(ctx context.Context,base string,b NativeJobBinding,owner nativeRuntimeOwner,route string)error{
 deny:=errors.New("synthetic admission denied; retain fixture")
 data,err:=nativeSyntheticAdmissionRecord(b,owner,route,"native-synthetic-admission-v1")
 if err!=nil||nativeSyntheticAdmissionBase(ctx,base)!=nil{return deny}
 evidence:=filepath.Join(base,"evidence")
 for _,name:=range []string{nativeJITInitializationSlot,nativeRuntimePublicationSlot,nativeJITSyntheticCompletionSlot,nativeJITSyntheticTreeSlot,nativeSyntheticReadySlot}{
  if _,err:=os.Lstat(filepath.Join(evidence,name));!os.IsNotExist(err){return deny}
 }
 for _,name:=range []string{nativeJITSyntheticRoot,nativeJITSyntheticTreeRoot}{
  if _,err:=os.Lstat(filepath.Join(base,name));!os.IsNotExist(err){return deny}
 }
 return recordNativeSyntheticCompletionKind(ctx,base,nativeSyntheticAdmissionSlot,data,func()error{return nativeSyntheticAdmissionBase(ctx,base)})
}

func checkNativeSyntheticPublicationReview(ctx context.Context,base string,b NativeJobBinding,owner nativeRuntimeOwner,pin RunnerPackage,m *RunnerTreeManifest)error{
 deny:=errors.New("synthetic publication review denied")
 if observeNativeSyntheticAdmission(ctx,base,b,owner,nativeSyntheticSeedPath)!=nil{return deny}
 want,err:=nativeSyntheticTreeRecord(b,owner,pin,m)
 if err!=nil{return deny}
 if verifyNativeSyntheticCompletionKind(ctx,base,nativeJITSyntheticTreeSlot,want,func()error{return verifyNativeSyntheticRuntimeTree(ctx,base,b,owner,m)})!=nil{return deny}
 return nil
}

func observeNativeSyntheticPublicationReview(ctx context.Context,base string,b NativeJobBinding,owner nativeRuntimeOwner,pin RunnerPackage,m *RunnerTreeManifest)error{
 want,err:=nativeSyntheticAdmissionRecord(b,owner,nativeSyntheticSeedPath,"native-synthetic-publication-review-v1")
 if err!=nil{return err}
 return verifyNativeSyntheticCompletionKind(ctx,base,nativeSyntheticReadySlot,want,func()error{return checkNativeSyntheticPublicationReview(ctx,base,b,owner,pin,m)})
}

// Single entry in this experiment. No real ACL grant or Runner process.
// The initialized path stops at review evidence; the legacy path only
// exercises the existing reservation seam in its disposable fixture.
func runNativeSyntheticAdmission(ctx context.Context,base string,b NativeJobBinding,owner nativeRuntimeOwner,route string,raw []byte,pin RunnerPackage,m *RunnerTreeManifest,afterWrite func(int))error{
 deny:=errors.New("synthetic route failed; retain admission")
 if claimNativeSyntheticAdmission(ctx,base,b,owner,route)!=nil||
  observeNativeSyntheticAdmission(ctx,base,b,owner,route)!=nil||ctx.Err()!=nil{return deny}
 if route==nativeSyntheticLegacyPath{
  return reserveNativeRuntimePublication(ctx,filepath.Join(base,"evidence"),b.Stage,b.ListenerSHA,owner,os.Geteuid())
 }
 if initializeNativeSyntheticRuntimeTree(ctx,base,b,owner,raw,pin,m,afterWrite)!=nil{return deny}
 data,err:=nativeSyntheticAdmissionRecord(b,owner,route,"native-synthetic-publication-review-v1")
 if err!=nil{return deny}
 return recordNativeSyntheticCompletionKind(ctx,base,nativeSyntheticReadySlot,data,func()error{return checkNativeSyntheticPublicationReview(ctx,base,b,owner,pin,m)})
}

func TestNativeSyntheticAdmission(t *testing.T){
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
 for _,name:=range []string{"initialized","legacy","concurrent","cancel after first","cancel after all","bad pin","partial admission","admission symlink","prior intent","prior publication","premature review","tamper admission","wrong identity","changed tree","wrong route"}{t.Run(name,func(t *testing.T){
  base,err:=filepath.EvalSymlinks(t.TempDir());if err!=nil{t.Fatal("fixture")}
  if os.Chmod(base,0700)!=nil{t.Fatal("fixture mode")}
  evidence:=filepath.Join(base,"evidence")
  if os.Mkdir(evidence,0700)!=nil{t.Fatal("evidence")}
  root:=filepath.Join(base,nativeJITSyntheticTreeRoot)
  t.Cleanup(func(){_ = os.Chmod(root,0700);_ = os.Chmod(filepath.Join(root,"bin"),0700)})
  ctx,cancel:=context.WithCancel(context.Background());defer cancel()
  b,p:=binding,pin
  admission:=filepath.Join(evidence,nativeSyntheticAdmissionSlot)
  ready:=filepath.Join(evidence,nativeSyntheticReadySlot)
  exists:=func(path string)bool{_,err:=os.Lstat(path);return err==nil}
  absent:=func(path string)bool{_,err:=os.Lstat(path);return os.IsNotExist(err)}
  run:=func(c context.Context,route string)error{
   return runNativeSyntheticAdmission(c,base,b,owner,route,raw,p,m,func(n int){
    if (name=="cancel after first"&&n==1)||(name=="cancel after all"&&n==3){cancel()}
   })
  }
  review:=func()error{return observeNativeSyntheticPublicationReview(context.Background(),base,b,owner,p,m)}
  switch name{
  case "partial admission":if os.Mkdir(admission,0700)!=nil{t.Fatal("fixture")}
  case "admission symlink":if os.Symlink("missing",admission)!=nil{t.Fatal("fixture")}
  case "prior intent":if os.Mkdir(filepath.Join(evidence,nativeJITInitializationSlot),0700)!=nil{t.Fatal("fixture")}
  case "prior publication":if os.Mkdir(filepath.Join(evidence,nativeRuntimePublicationSlot),0700)!=nil{t.Fatal("fixture")}
  case "premature review":
   if claimNativeSyntheticAdmission(ctx,base,b,owner,nativeSyntheticSeedPath)!=nil{t.Fatal("claim")}
   data,err:=nativeSyntheticAdmissionRecord(b,owner,nativeSyntheticSeedPath,"native-synthetic-publication-review-v1");if err!=nil{t.Fatal("record")}
   if recordNativeSyntheticCompletionKind(ctx,base,nativeSyntheticReadySlot,data,func()error{return checkNativeSyntheticPublicationReview(ctx,base,b,owner,p,m)})==nil{t.Fatal("premature record accepted")}
  case "bad pin":p.Size++
  }
  switch name{
  case "partial admission","admission symlink","prior intent","prior publication","premature review":
   if run(ctx,nativeSyntheticSeedPath)==nil||run(ctx,nativeSyntheticLegacyPath)==nil||review()==nil||!absent(ready)||!absent(root){t.Fatal("unsafe admission accepted")}
   return
  case "wrong route":
   if run(ctx,"unknown")==nil||!absent(admission)||!absent(root)||!absent(ready){t.Fatal("unknown route accepted")}
   return
  }
  route:=nativeSyntheticSeedPath
  if name=="legacy"{route=nativeSyntheticLegacyPath}
  if name=="concurrent"{
   var wg sync.WaitGroup
   winners:=make(chan string,2)
   for _,candidate:=range []string{nativeSyntheticLegacyPath,nativeSyntheticSeedPath}{
    wg.Add(1);go func(candidate string){defer wg.Done();if run(ctx,candidate)==nil{winners<-candidate}}(candidate)
   }
   wg.Wait();close(winners)
   if len(winners)!=1{t.Fatal("not exactly one admitted route")}
   route=<-winners
  }else{
   err:=run(ctx,route)
   if name=="cancel after first"||name=="cancel after all"||name=="bad pin"{
    if err==nil||review()==nil||!exists(admission)||!absent(ready)||!absent(filepath.Join(evidence,nativeRuntimePublicationSlot)){t.Fatal("failed path escaped")}
    if run(context.Background(),nativeSyntheticLegacyPath)==nil||run(context.Background(),nativeSyntheticSeedPath)==nil{t.Fatal("failed path replay")}
    return
   }
   if err!=nil{t.Fatal("route failed")}
  }
  if observeNativeSyntheticAdmission(context.Background(),base,b,owner,route)!=nil{t.Fatal("admission unverified")}
  if run(context.Background(),nativeSyntheticLegacyPath)==nil||run(context.Background(),nativeSyntheticSeedPath)==nil{t.Fatal("replay accepted")}
  if route==nativeSyntheticLegacyPath{
   if verifyNativeRuntimePublication(context.Background(),evidence,b.Stage,b.ListenerSHA,owner,os.Geteuid())!=nil||
    !absent(root)||!absent(ready)||!absent(filepath.Join(evidence,nativeJITInitializationSlot))||review()==nil{t.Fatal("legacy crossed into initialized path")}
   return
  }
  if review()!=nil||!absent(filepath.Join(evidence,nativeRuntimePublicationSlot)){t.Fatal("review evidence invalid")}
  switch name{
  case "initialized","concurrent":return
  case "tamper admission":if os.WriteFile(filepath.Join(admission,"completion.json"),[]byte("{}"),0600)!=nil{t.Fatal("fixture")}
  case "wrong identity":b.RunnerID++
  case "changed tree":if os.WriteFile(filepath.Join(root,".runner"),[]byte("changed"),0600)!=nil{t.Fatal("fixture")}
  }
  if review()==nil||run(context.Background(),nativeSyntheticLegacyPath)==nil{t.Fatal("invalid review accepted")}
 })}
}
