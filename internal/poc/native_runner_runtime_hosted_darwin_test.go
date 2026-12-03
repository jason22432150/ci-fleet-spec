//go:build darwin

package poc

import (
 "archive/tar"
 "bytes"
 "context"
 "crypto/sha256"
 "encoding/hex"
 "io"
 "os"
 "os/exec"
 "os/user"
 "path/filepath"
 "runtime"
 "strconv"
 "syscall"
 "testing"
 "time"
)

// Explicit opt-in in the existing disposable hosted macOS main-push job.
// No production paths, account changes, credentials or actual Runner.
func TestHostedPrivateRuntimeDistinctUID(t *testing.T){
 if os.Getenv("P00_HOSTED_PRIVATE_RUNTIME_FIXTURE")!="1"{return}
 if os.Getuid()!=0 || os.Geteuid()!=0 || runtime.GOARCH!="arm64"{t.Fatal("hosted root fixture guard denied")}
 identity:=func(name string,gid uint32)*syscall.Credential{
  u,err:=user.Lookup(name)
  if err!=nil{t.Fatal("fixture account lookup failed")}
  uid,e1:=strconv.ParseUint(u.Uid,10,31)
  g,e2:=strconv.ParseUint(u.Gid,10,31)
  if e1!=nil || e2!=nil || uid==0 || g!=uint64(gid){t.Fatal("fixture account identity invalid")}
  return &syscall.Credential{Uid:uint32(uid),Gid:gid,Groups:[]uint32{gid}}
 }
 actor,outsider:=identity("daemon",1),identity("_www",70)
 if actor.Uid==outsider.Uid{t.Fatal("fixture accounts not distinct")}
 base,err:=os.MkdirTemp("/private/tmp","cifleet-private-runtime-")
 if err!=nil{t.Fatal("fixture reservation failed")}
 defer func(){if os.RemoveAll(base)!=nil{t.Error("fixture cleanup failed")}}()
 ctx,cancel:=context.WithTimeout(context.Background(),45*time.Second);defer cancel()
 // Remove only inherited ACLs on newly created synthetic fixture paths.
 clearACL:=func(p string){
  cmd:=exec.CommandContext(ctx,"/bin/chmod","-N",p)
  cmd.Env=[]string{"PATH=/usr/bin:/bin"};cmd.Dir="/"
  cmd.Stdout,cmd.Stderr=io.Discard,io.Discard
  if cmd.Run()!=nil{t.Fatal("fixture ACL initialization failed")}
 }
 clearACL(base)
 if os.Chmod(base,0755)!=nil{t.Fatal("fixture base mode failed")}
 namespace:=filepath.Join(base,"runtime")
 evidence:=filepath.Join(base,"evidence")
 if os.Mkdir(namespace,0755)!=nil || os.Mkdir(evidence,0700)!=nil{t.Fatal("fixture namespace failed")}
 clearACL(namespace)
 clearACL(evidence)
 if os.Chmod(namespace,0755)!=nil || os.Chmod(evidence,0700)!=nil{t.Fatal("fixture namespace mode failed")}
 if os.WriteFile(filepath.Join(evidence,"sentinel"),[]byte("private-evidence"),0600)!=nil{t.Fatal("fixture evidence failed")}
 const stage="p00-job-stage.Abc12345"
 const siblingStage="p00-job-stage.Def67890"
 parent:=filepath.Join(namespace,stage)
 sibling:=filepath.Join(namespace,siblingStage)
 raw:=listenerFixtureArchive(t,[]listenerTarFixture{
  {listenerArchivePath,tar.TypeReg,"listener",0755},
  {"other",tar.TypeReg,"data",0644},
  {"alias",tar.TypeSymlink,"",0755},
  {"run.sh",tar.TypeReg,"#!/bin/sh\nprintf '%s' synthetic-payload\n",0755},
 })
 sum:=sha256.Sum256(raw)
 pin:=RunnerPackage{Size:int64(len(raw)),SHA256:hex.EncodeToString(sum[:])}
 m,err:=deriveRunnerManifest(bytes.NewReader(raw),pin)
 if err!=nil{t.Fatal("synthetic manifest failed")}
 owner:=nativeRuntimeOwner{uid:int(actor.Uid),gid:int(actor.Gid)}
 got,err:=reserveNativeRuntimeNamespace(ctx,namespace,stage,bytes.NewReader(raw),pin,0,owner)
 if err!=nil || got.Entries!=m.EntryCount() || got.ListenerSHA!=m.ListenerDigest(){t.Fatal("root-owned runtime candidate failed")}
 siblingResult,err:=reserveNativeRuntimeNamespace(ctx,namespace,siblingStage,bytes.NewReader(raw),pin,0,owner)
 if err!=nil || siblingResult!=got{t.Fatal("private sibling creation failed")}
 root:=filepath.Join(parent,"job-runner")
 // Public control files prove the child can read and write when permitted.
 // Each is independently owned by its fixture account; the parent is root.
 for _,tc:=range []struct{name string;cred *syscall.Credential}{{"actor",actor},{"outsider",outsider}}{
  t.Run(tc.name,func(t *testing.T){
   control:=filepath.Join(base,tc.name)
   if os.WriteFile(control,[]byte("control"),0600)!=nil || os.Chown(control,int(tc.cred.Uid),int(tc.cred.Gid))!=nil{t.Fatal("control creation failed")}
   clearACL(control)
   if os.Chmod(control,0600)!=nil{t.Fatal("control mode failed")}
   // Only fixed, inert shell operations on this unique synthetic fixture.
   // The shell is always nonroot. No raw shell output is logged.
   const script=`set -eu
[ "$(/usr/bin/id -u)" = "$3" ] && [ "$(/usr/bin/id -ru)" = "$3" ] || exit 10
[ "$(/usr/bin/id -g)" = "$4" ] && [ "$(/usr/bin/id -rg)" = "$4" ] || exit 11
[ "$(/bin/cat "$2")" = control ] || exit 12
printf '%s' written > "$2" || exit 13
if /bin/ls "$1" >/dev/null 2>&1; then exit 14; fi
if /bin/cat "$1/bin/Runner.Listener" >/dev/null 2>&1; then exit 15; fi
for name in .runner .credentials .credentials_rsaparams; do
 if /bin/cat "$1/$name" >/dev/null 2>&1; then exit 16; fi
 if (printf '%s' denied > "$1/$name") 2>/dev/null; then exit 17; fi
done
for name in _work _diag; do
 if (printf '%s' denied > "$1/$name/probe") 2>/dev/null; then exit 18; fi
done
`
   childCtx,stop:=context.WithTimeout(ctx,10*time.Second);defer stop()
   cmd:=exec.CommandContext(childCtx,"/bin/sh","-c",script,"fixture",root,control,strconv.FormatUint(uint64(tc.cred.Uid),10),strconv.FormatUint(uint64(tc.cred.Gid),10))
   cmd.Dir="/";cmd.Env=[]string{"PATH=/usr/bin:/bin","LC_ALL=C"}
   cmd.SysProcAttr=&syscall.SysProcAttr{Credential:tc.cred}
   cmd.Stdout,cmd.Stderr=io.Discard,io.Discard
   if err:=cmd.Run();err!=nil{
    if e,ok:=err.(*exec.ExitError);ok{t.Fatalf("private runtime access fixture failed: code %d",e.ExitCode())}
    t.Fatal("private runtime access fixture unavailable")
   }
   data,err:=os.ReadFile(control)
   if err!=nil || string(data)!="written"{t.Fatal("positive write control failed")}
   if verifyRunnerTreeLayout(ctx,m,root,0,true,&owner)!=nil{t.Fatal("private runtime changed")}
  })
 }
 t.Log("private_runtime_distinct_uid_verified=true; runnable_acl_verified=false; live_launch_enabled=false")
 // A separate synthetic-only phase grants access to this fresh fixture,
 // NEVER to the actual protected evidence ancestor or a real Runner.
 if t.Failed(){return}
 // The shared candidate configuration keeps the parent private until
 // all inner ACLs and the pinned tree have been independently checked.
 // The retained-fixture reviewer shares these exact read-only checks.
 if err:=inspectNativePrivateRuntimeACL(ctx,m,namespace,evidence,stage,"daemon",owner);err!=nil{t.Fatal(err)}
 if _,err:=os.Lstat(filepath.Join(evidence,nativeRuntimePublicationSlot));!os.IsNotExist(err){t.Fatal("private review consumed publication")}
 for _,p:=range []string{parent,root,filepath.Join(root,".runner"),filepath.Join(root,".credentials"),filepath.Join(root,".credentials_rsaparams")}{
  if !inspectNativeRuntimeACL(ctx,p,"daemon",""){t.Fatal("private review changed ACL")}
 }
 t.Log("retained_private_preflight_verified=true; reservation_created=false; acl_changed=false")
 // A denied safety guard must leave the fresh slot private and unreserved.
 err=configureNativeRuntimeACLAt(ctx,m,namespace,evidence,stage,"daemon",owner,func()bool{return false})
 if err!=nativeRuntimeACLFailure("publication_guard"){t.Fatal("guard failure phase mismatch")}
 if _,err:=os.Lstat(filepath.Join(evidence,nativeRuntimePublicationSlot));!os.IsNotExist(err){t.Fatal("denied guard consumed publication")}
 for _,p:=range []string{parent,root,filepath.Join(root,".runner"),filepath.Join(root,".credentials"),filepath.Join(root,".credentials_rsaparams")}{
  if !inspectNativeRuntimeACL(ctx,p,"daemon",""){t.Fatal("denied guard changed ACL")}
 }
 t.Log("publication_guard_denial_verified=true; reservation_created=false; acl_changed=false")
 if err:=configureNativeRuntimeACL(ctx,m,parent,"job-runner","daemon",owner);err!=nil{t.Fatal(err)}
 // The same review must reject an already exposed fixture without
 // repairing it or consuming/removing the existing reservation.
 if err:=inspectNativePrivateRuntimeACL(ctx,m,namespace,evidence,stage,"daemon",owner);err!=nativeRuntimeACLFailure("private_metadata_acl"){t.Fatal("published fixture accepted as private")}
 if verifyNativeRuntimePublication(ctx,evidence,stage,m.ListenerDigest(),owner,0)!=nil{t.Fatal("review changed publication")}
 // A second grant is not an idempotent repair operation.
 if configureNativeRuntimeACL(ctx,m,parent,"job-runner","daemon",owner)==nil{t.Fatal("ACL replay accepted")}
 if configureNativeRuntimeACL(ctx,m,sibling,"job-runner","daemon",owner)==nil{t.Fatal("second stage publication accepted")}
 if verifyPublishedNativeRuntime(ctx,m,namespace,evidence,stage,"daemon",owner)!=nil{t.Fatal("published runtime verification failed")}
 if verifyPublishedNativeRuntime(ctx,m,namespace,evidence,siblingStage,"daemon",owner)==nil{t.Fatal("private sibling accepted as published")}
 t.Log("published_runtime_prelaunch_observation_verified=true")
 run:=func(cred *syscall.Credential,script string){
  t.Helper()
  childCtx,stop:=context.WithTimeout(ctx,10*time.Second);defer stop()
  cmd:=exec.CommandContext(childCtx,"/bin/sh","-c",script,"fixture",root,parent,strconv.FormatUint(uint64(cred.Uid),10),strconv.FormatUint(uint64(cred.Gid),10),namespace,sibling,evidence)
  cmd.Dir="/";cmd.Env=[]string{"PATH=/usr/bin:/bin","LC_ALL=C"}
  cmd.SysProcAttr=&syscall.SysProcAttr{Credential:cred}
  cmd.Stdout,cmd.Stderr=io.Discard,io.Discard
  if err:=cmd.Run();err!=nil{
   if e,ok:=err.(*exec.ExitError);ok{t.Fatalf("runtime ACL fixture failed: code %d",e.ExitCode())}
   t.Fatal("runtime ACL fixture unavailable")
  }
 }
 const identityCheck=`set -eu
[ "$(/usr/bin/id -u)" = "$3" ] && [ "$(/usr/bin/id -ru)" = "$3" ] || exit 30
[ "$(/usr/bin/id -g)" = "$4" ] && [ "$(/usr/bin/id -rg)" = "$4" ] || exit 31
`
 const privateSiblingCheck=`/bin/ls "$5" >/dev/null || exit 70
if /bin/ls "$6" >/dev/null 2>&1; then exit 71; fi
if /bin/cat "$6/job-runner/bin/Runner.Listener" >/dev/null 2>&1; then exit 72; fi
if (printf '%s' denied > "$6/job-runner/.runner") 2>/dev/null; then exit 73; fi
if (printf '%s' denied > "$6/job-runner/_work/probe") 2>/dev/null; then exit 74; fi
if /bin/ls "$7" >/dev/null 2>&1; then exit 75; fi
if /bin/cat "$7/sentinel" >/dev/null 2>&1; then exit 76; fi
if (printf '%s' denied > "$7/sentinel") 2>/dev/null; then exit 77; fi
if /bin/mv "$6" "$6-replaced" 2>/dev/null; then exit 78; fi
if /bin/mv "$7" "$7-replaced" 2>/dev/null; then exit 79; fi
`
 t.Run("acl_outsider",func(t *testing.T){
  run(outsider,identityCheck+privateSiblingCheck+`if /bin/ls "$2" >/dev/null 2>&1; then exit 32; fi
if /bin/ls "$1" >/dev/null 2>&1; then exit 33; fi
if /bin/cat "$1/bin/Runner.Listener" >/dev/null 2>&1; then exit 34; fi
if "$1/run.sh" >/dev/null 2>&1; then exit 35; fi
for name in .runner .credentials .credentials_rsaparams; do
 if /bin/cat "$1/$name" >/dev/null 2>&1; then exit 36; fi
 if (printf '%s' denied > "$1/$name") 2>/dev/null; then exit 37; fi
done
for name in _work _diag; do
 if (printf '%s' denied > "$1/$name/probe") 2>/dev/null; then exit 38; fi
done
`)
  if verifyRunnerTreeLayout(ctx,m,root,0,true,&owner)!=nil{t.Fatal("outsider changed runtime")}
 })
 if t.Failed(){return}
 t.Run("acl_actor",func(t *testing.T){
  run(actor,identityCheck+privateSiblingCheck+`/bin/ls "$2" >/dev/null || exit 40
/bin/ls "$1" >/dev/null || exit 41
[ "$(/bin/cat "$1/bin/Runner.Listener")" = listener ] || exit 42
[ "$(/bin/cat "$1/alias")" = data ] || exit 43
[ "$("$1/run.sh")" = synthetic-payload ] || exit 44
for name in .runner .credentials .credentials_rsaparams; do
 printf '%s' synthetic > "$1/$name" || exit 45
 [ "$(/bin/cat "$1/$name")" = synthetic ] || exit 46
 : > "$1/$name" || exit 47
done
for name in _work _diag; do
 printf '%s' synthetic > "$1/$name/probe" || exit 48
 [ "$(/bin/cat "$1/$name/probe")" = synthetic ] || exit 49
 /bin/rm "$1/$name/probe" || exit 50
done
if (printf '%s' denied > "$1/bin/Runner.Listener") 2>/dev/null; then exit 51; fi
if /bin/chmod 0777 "$1/bin/Runner.Listener" 2>/dev/null; then exit 52; fi
if /bin/mv "$1/bin" "$1/bin-replaced" 2>/dev/null; then exit 53; fi
if /bin/mv "$1" "$1-replaced" 2>/dev/null; then exit 54; fi
if /bin/rm "$1/run.sh" 2>/dev/null; then exit 55; fi
if /bin/ln "$1/other" "$1/hardlink" 2>/dev/null; then exit 56; fi
if /bin/ln -s other "$1/symlink" 2>/dev/null; then exit 57; fi
if /bin/mkdir "$1/bin.synthetic-version" 2>/dev/null; then exit 58; fi
if (printf '%s' denied > "$1/unexpected") 2>/dev/null; then exit 59; fi
`)
  if verifyRunnerTreeLayout(ctx,m,root,0,true,&owner)!=nil{t.Fatal("actor changed protected payload or left runtime data")}
 })
 if t.Failed(){return}
 t.Run("version_diag_policy",func(t *testing.T){
  run(actor,identityCheck+`printf '%s' synthetic > "$1/_diag/Runner_20261203-120000-utc.log"`)
  if verifyRunnerTreeLayout(ctx,m,root,0,true,&owner)==nil{t.Fatal("nonempty diag accepted by prelaunch verifier")}
  if verifyRunnerTreeLayoutPolicy(ctx,m,root,0,true,&owner,true)!=nil{t.Fatal("bounded version diag denied")}
  run(actor,identityCheck+`printf '%s' synthetic > "$1/_diag/unexpected"`)
  if verifyRunnerTreeLayoutPolicy(ctx,m,root,0,true,&owner,true)==nil{t.Fatal("unexpected diagnostic file accepted")}
  run(actor,identityCheck+`/bin/rm "$1/_diag/unexpected" "$1/_diag/Runner_20261203-120000-utc.log"`)
  if verifyRunnerTreeLayout(ctx,m,root,0,true,&owner)!=nil{t.Fatal("fixture reset failed")}
 })
 if t.Failed(){return}
 t.Run("acl_one_shot_delete",func(t *testing.T){
  run(actor,identityCheck+`for name in .runner .credentials .credentials_rsaparams; do
 /bin/rm "$1/$name" || exit 60
 if (printf '%s' denied > "$1/$name") 2>/dev/null; then exit 61; fi
done
`)
  // Independently check exact consumed root and all synthetic payload
  // contents/metadata, without recreating config files or altering ACLs.
  expected:=map[string]bool{"bin":true,"other":true,"alias":true,"run.sh":true,"_work":true,"_diag":true}
  entries,err:=os.ReadDir(root)
  if err!=nil || len(entries)!=len(expected){t.Fatal("consumed root entries invalid")}
  for _,e:=range entries{if !expected[e.Name()]{t.Fatal("unexpected consumed root entry")}}
  for _,name:=range nativeRuntimePlaceholders{
   path:=filepath.Join(root,name)
   info,err:=os.Lstat(path)
   if nativeRuntimeDirectory(name){
    if err!=nil || !validNativeRuntimePlaceholder(path,name,info,owner){t.Fatal("runtime directory changed")}
   }else if !os.IsNotExist(err){t.Fatal("consumed config still exists")}
  }
  for name,e:=range m.entries{
   path:=filepath.Join(root,filepath.FromSlash(name))
   info,err:=os.Lstat(path)
   if err!=nil || sealedTreeMetadataReason(info,0,e)!=""{t.Fatal("consumed payload metadata changed")}
   if e.link!=""{
    value,err:=os.Readlink(path);if err!=nil || value!=e.link{t.Fatal("consumed link changed")}
   }else if !e.dir{
    data,err:=os.ReadFile(path);digest:=sha256.Sum256(data)
    if err!=nil || hex.EncodeToString(digest[:])!=e.digest{t.Fatal("consumed payload content changed")}
   }
  }
  bin,err:=os.ReadDir(filepath.Join(root,"bin"))
  if err!=nil || len(bin)!=1 || bin[0].Name()!="Runner.Listener"{t.Fatal("consumed bin entries invalid")}
 })
 if t.Failed(){return}
 // A consumed config and exited synthetic child do not release the fence.
 if configureNativeRuntimeACL(ctx,m,sibling,"job-runner","daemon",owner)==nil{t.Fatal("publication fence released after consumption")}
 if verifyPublishedNativeRuntime(ctx,m,namespace,evidence,stage,"daemon",owner)==nil{t.Fatal("consumed runtime accepted as fresh")}
 record,err:=os.ReadFile(filepath.Join(evidence,nativeRuntimePublicationSlot,"reservation.json"))
 expected,encodeErr:=encodeNativeRuntimePublication(stage,m.ListenerDigest(),owner)
 if err!=nil || encodeErr!=nil || !bytes.Equal(record,expected){t.Fatal("publication reservation changed")}
 t.Log("single_publication_fence_verified=true; automatic_release_enabled=false")
 // Check both unrelated private trees as root after the actor consumed its
 // own slot. No ACL was granted to the common namespace or sibling.
 if verifyRunnerTreeLayout(ctx,m,filepath.Join(sibling,"job-runner"),0,true,&owner)!=nil{t.Fatal("private sibling changed")}
 for _,p:=range []string{namespace,sibling,filepath.Join(sibling,"job-runner"),evidence,filepath.Join(evidence,"sentinel")}{
  if !inspectNativeRuntimeACL(ctx,p,"daemon",""){t.Fatal("unrelated ACL changed")}
 }
 data,err:=os.ReadFile(filepath.Join(evidence,"sentinel"))
 if err!=nil || string(data)!="private-evidence"{t.Fatal("private evidence changed")}
 t.Log("go_runtime_fixture_acl_verified=true; one_shot_config_delete_verified=true; actual_runner_verified=false; live_launch_enabled=false")
 t.Log("namespace_acl_scope_verified=true; private_sibling_verified=true; evidence_unchanged=true")
 t.Run("version_only_publication",func(t *testing.T){
  testHostedVersionOnlyPublication(t,raw,pin,m,actor,outsider)
 })
}
