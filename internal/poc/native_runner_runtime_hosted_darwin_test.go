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
 parent:=filepath.Join(base,"private")
 if os.Mkdir(parent,0700)!=nil{t.Fatal("fixture parent failed")}
 clearACL(parent)
 if os.Chmod(parent,0700)!=nil{t.Fatal("fixture parent mode failed")}
 raw:=listenerFixtureArchive(t,[]listenerTarFixture{
  {listenerArchivePath,tar.TypeReg,"listener",0755},
  {"other",tar.TypeReg,"data",0644},
  {"alias",tar.TypeSymlink,"",0755},
 })
 sum:=sha256.Sum256(raw)
 pin:=RunnerPackage{Size:int64(len(raw)),SHA256:hex.EncodeToString(sum[:])}
 m,err:=deriveRunnerManifest(bytes.NewReader(raw),pin)
 if err!=nil{t.Fatal("synthetic manifest failed")}
 owner:=nativeRuntimeOwner{uid:int(actor.Uid),gid:int(actor.Gid)}
 got,err:=materializeSealedRunnerLayout(ctx,parent,"runtime",bytes.NewReader(raw),pin,0,&owner)
 if err!=nil || got.Entries!=m.EntryCount() || got.ListenerSHA!=m.ListenerDigest(){t.Fatal("root-owned runtime candidate failed")}
 root:=filepath.Join(parent,"runtime")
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
}
