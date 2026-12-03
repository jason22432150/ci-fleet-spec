//go:build darwin

package poc

import (
 "bytes"
 "context"
 "io"
 "os"
 "os/exec"
 "path/filepath"
 "strconv"
 "syscall"
 "testing"
 "time"
)

// Invoked only inside the existing opt-in hosted root test, with its
// synthetic archive and distinct unprivileged credentials.
func testHostedVersionOnlyPublication(t *testing.T,raw []byte,pin RunnerPackage,m *RunnerTreeManifest,actor,outsider *syscall.Credential){
 t.Helper()
 ctx,cancel:=context.WithTimeout(context.Background(),45*time.Second);defer cancel()
 base,err:=os.MkdirTemp("/private/tmp","cifleet-version-only-")
 if err!=nil{t.Fatal("version fixture reservation failed")}
 defer func(){if os.RemoveAll(base)!=nil{t.Error("version fixture cleanup failed")}}()
 namespace,evidence:=filepath.Join(base,"runtime"),filepath.Join(base,"evidence")
 if os.Mkdir(namespace,0700)!=nil || os.Mkdir(evidence,0700)!=nil{t.Fatal("fixture namespace")}
 for _,p:=range []string{base,namespace,evidence}{
  cmd:=exec.CommandContext(ctx,"/bin/chmod","-N",p)
  cmd.Dir="/";cmd.Env=[]string{"PATH=/usr/bin:/bin","LC_ALL=C"};cmd.Stdout,cmd.Stderr=io.Discard,io.Discard
  if cmd.Run()!=nil{t.Fatal("fixture ACL initialization")}
  mode:=os.FileMode(0755);if p==evidence{mode=0700}
  if os.Chmod(p,mode)!=nil{t.Fatal("fixture mode")}
 }
 const stage="p00-job-stage.Version1"
 owner:=nativeRuntimeOwner{int(actor.Uid),int(actor.Gid)}
 root:=filepath.Join(namespace,stage,"job-runner")
 got,err:=reserveNativeVersionOnlyNamespace(ctx,namespace,stage,bytes.NewReader(raw),pin,0,owner)
 if err!=nil||got.Entries!=m.EntryCount()||got.ListenerSHA!=m.ListenerDigest(){t.Fatal("version materialization",err)}
 if inspectNativePrivateRuntimeACL(ctx,m,namespace,evidence,stage,"daemon",owner)==nil{t.Fatal("version accepted as JIT")}
 if configureNativeRuntimeACLAt(ctx,m,namespace,evidence,stage,"daemon",owner,func()bool{return true})==nil{t.Fatal("JIT grant accepted version")}
 if err:=configureHostedNativeVersionOnlyACL(ctx,m,namespace,evidence,stage,owner,func()bool{return false});err!=nativeRuntimeACLFailure("publication_guard"){t.Fatal("denial did not preserve phase")}
 if _,err:=os.Lstat(filepath.Join(evidence,nativeRuntimePublicationSlot));!os.IsNotExist(err){t.Fatal("denial consumed reservation")}
 for _,p:=range []string{filepath.Dir(root),root,filepath.Join(root,"_work"),filepath.Join(root,"_diag")}{
  if !inspectNativeRuntimeACL(ctx,p,"daemon",""){t.Fatal("denial changed ACL")}
 }
 if err:=configureHostedNativeVersionOnlyACL(ctx,m,namespace,evidence,stage,owner,func()bool{return ctx.Err()==nil});err!=nil{t.Fatal(err)}
 if configureHostedNativeVersionOnlyACL(ctx,m,namespace,evidence,stage,owner,func()bool{return true})==nil{t.Fatal("replay accepted")}
 if verifyPublishedNativeRuntime(ctx,m,namespace,evidence,stage,"daemon",owner)==nil ||
  verifyNativeRuntimePublication(ctx,evidence,stage,m.ListenerDigest(),owner,0)==nil{t.Fatal("version publication accepted as JIT")}
 if verifyPublishedNativeRuntimeKind(ctx,m,namespace,evidence,stage,"daemon",owner,true)!=nil{t.Fatal("version publication unverified")}
 run:=func(cred *syscall.Credential,script string){
  t.Helper()
  bounded,stop:=context.WithTimeout(ctx,10*time.Second);defer stop()
  cmd:=exec.CommandContext(bounded,"/bin/sh","-c",script,"fixture",root,evidence,strconv.FormatUint(uint64(cred.Uid),10),strconv.FormatUint(uint64(cred.Gid),10))
  cmd.Dir="/";cmd.Env=[]string{"PATH=/usr/bin:/bin","LC_ALL=C"}
  cmd.SysProcAttr=&syscall.SysProcAttr{Credential:cred}
  cmd.Stdout,cmd.Stderr=io.Discard,io.Discard
  if err:=cmd.Run();err!=nil{if e,ok:=err.(*exec.ExitError);ok{t.Fatalf("version access fixture exit %d",e.ExitCode())};t.Fatal("version access fixture unavailable")}
 }
 const identity=`set -eu
[ "$(id -u)" = "$3" ] && [ "$(id -ru)" = "$3" ] || exit 10
[ "$(id -g)" = "$4" ] && [ "$(id -rg)" = "$4" ] || exit 11
`
 run(outsider,identity+`if /bin/ls "$1" >/dev/null 2>&1; then exit 20; fi
if /bin/cat "$1/bin/Runner.Listener" >/dev/null 2>&1; then exit 21; fi
if (printf x > "$1/_work/denied") 2>/dev/null; then exit 22; fi
if /bin/ls "$2" >/dev/null 2>&1; then exit 23; fi
`)
 run(actor,identity+`p="$1"
while [ "$p" != "/" ]; do
 /bin/ls "$p" >/dev/null || exit 30
 p="$(/usr/bin/dirname "$p")"
done
/bin/ls / >/dev/null
[ "$(/bin/cat "$1/bin/Runner.Listener")" = listener ] || exit 31
[ "$("$1/run.sh")" = synthetic-payload ] || exit 32
if /bin/ls "$2" >/dev/null 2>&1; then exit 33; fi
for n in .runner .credentials .credentials_rsaparams .runner_migrated .credentials_migrated .RUNNER unexpected; do
 test ! -e "$1/$n"
 if (set -C; printf x > "$1/$n") 2>/dev/null; then exit 34; fi
done
for n in _work _diag; do
 (set -C; printf x > "$1/$n/probe")
 [ "$(/bin/cat "$1/$n/probe")" = x ] || exit 35
 /bin/rm "$1/$n/probe"
done
if (printf x > "$1/bin/Runner.Listener") 2>/dev/null; then exit 36; fi
if /bin/mkdir "$1/bin.synthetic" 2>/dev/null; then exit 37; fi
`)
 if verifyPublishedNativeRuntimeKind(ctx,m,namespace,evidence,stage,"daemon",owner,true)!=nil{t.Fatal("version tree or ACL changed")}
 for _,p:=range []string{base,namespace,evidence,filepath.Join(root,"_work"),filepath.Join(root,"_diag")}{
  if !inspectNativeRuntimeACL(ctx,p,"daemon",""){t.Fatal("unexpected ACL")}
 }
 t.Log("version_only_publication_verified=true; config_creation_denied=true; ancestor_listing_verified=true; jit_record_rejected=true; actual_runner_verified=false; live_launch_enabled=false")
 t.Run("post_version",func(t *testing.T){
  verify:=func()error{return verifyPublishedNativeVersionOnlyAfter(ctx,m,namespace,evidence,stage,"daemon",owner)}
  if verify()!=nil{t.Fatal("empty diagnostic directory rejected")}
  logPath:=filepath.Join(root,"_diag","Runner_20261203-120000-utc.log")
  run(actor,identity+`umask 077
(set -C; printf '%s' synthetic > "$1/_diag/Runner_20261203-120000-utc.log")
`)
  if verify()!=nil{t.Fatal("bounded diagnostic metadata rejected")}
  if verifyPublishedNativeRuntimeKind(ctx,m,namespace,evidence,stage,"daemon",owner,true)==nil{t.Fatal("post-version accepted as fresh")}
  if verifyPublishedNativeRuntimePolicy(ctx,m,namespace,evidence,stage,"daemon",owner,false,true)==nil{t.Fatal("post-version policy accepted JIT")}
  run(actor,identity+`umask 077
(set -C; printf x > "$1/_diag/unexpected")
`)
  if verify()==nil{t.Fatal("unexpected log accepted")}
  run(actor,identity+`/bin/rm "$1/_diag/unexpected"
(set -C; printf x > "$1/_work/unexpected")
`)
  if verify()==nil{t.Fatal("unexpected work entry accepted")}
  run(actor,identity+`/bin/rm "$1/_work/unexpected"
`)
  if os.Chmod(logPath,0666)!=nil{t.Fatal("fixture chmod")}
  if verify()==nil{t.Fatal("unsafe log mode accepted")}
  if os.Chmod(logPath,0600)!=nil{t.Fatal("fixture restore")}
  if os.Chown(logPath,owner.uid,int(outsider.Gid))!=nil{t.Fatal("fixture group")}
  if verify()==nil{t.Fatal("wrong log group accepted")}
  if os.Chown(logPath,owner.uid,owner.gid)!=nil{t.Fatal("fixture restore")}
  // Only the disposable hosted test changes its own files/ACLs.
  cmd:=exec.CommandContext(ctx,"/bin/chmod","+a","user:daemon allow read",logPath)
  cmd.Dir="/";cmd.Env=[]string{"PATH=/usr/bin:/bin","LC_ALL=C"}
  cmd.Stdout,cmd.Stderr=io.Discard,io.Discard
  if cmd.Run()!=nil{t.Fatal("fixture log ACL")}
  if verify()==nil{t.Fatal("unexpected log ACL accepted")}
  cmd=exec.CommandContext(ctx,"/bin/chmod","-N",logPath)
  cmd.Dir="/";cmd.Env=[]string{"PATH=/usr/bin:/bin","LC_ALL=C"}
  cmd.Stdout,cmd.Stderr=io.Discard,io.Discard
  if cmd.Run()!=nil{t.Fatal("fixture log ACL restore")}
  if os.WriteFile(filepath.Join(root,".runner"),nil,0600)!=nil{t.Fatal("fixture config")}
  if verify()==nil{t.Fatal("config accepted after version")}
  if os.Remove(filepath.Join(root,".runner"))!=nil{t.Fatal("fixture restore")}
  recordPath:=filepath.Join(evidence,nativeRuntimePublicationSlot,"reservation.json")
  wrong,err:=encodeNativeRuntimePublication(stage,m.ListenerDigest(),owner)
  if err!=nil||os.WriteFile(recordPath,wrong,0600)!=nil{t.Fatal("fixture record")}
  if verify()==nil{t.Fatal("JIT protocol accepted after version")}
  right,err:=encodeNativeRuntimePublicationKind(stage,m.ListenerDigest(),owner,true)
  if err!=nil||os.WriteFile(recordPath,right,0600)!=nil{t.Fatal("fixture restore")}
  if verify()!=nil{t.Fatal("restored synthetic fixture rejected")}
  t.Log("version_only_post_verified=true; strict_prelaunch_rejected=true; unsafe_diag_rejected=true; config_rejected=true; wrong_protocol_rejected=true; actual_runner_verified=false; live_launch_enabled=false")
 })
}
