//go:build darwin || linux

package sdk

import (
 "context"
 "errors"
 "fmt"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "syscall"
 "unicode"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

// Only fixed protected paths are passed to macOS ls; no runner-controlled
// filenames or shell. Deny any allow ACE, unknown format or command error.
// Deny-only ACEs cannot grant access. This is not an effective-access
// audit of every runner file or all host resources.
func noAllowACL(raw string)bool{
 if len(raw)==0 || len(raw)>65536 || !strings.HasSuffix(raw,"\n"){return false}
 lines:=strings.Split(strings.TrimSuffix(raw,"\n"),"\n")
 if len(lines)==0 || len(lines[0])<10{return false}
 for _,line:=range lines[1:]{
  fields:=strings.Fields(line)
  if len(fields)<4 || !strings.HasSuffix(fields[0],":"){return false}
  for _,r:=range strings.TrimSuffix(fields[0],":"){if !unicode.IsDigit(r){return false}}
  if fields[2]!="deny"{return false}
 }
 return true
}
func verifyProtectedNativeACL(ctx context.Context)error{
 deny:=errors.New("protected path ACL not verified")
 paths:=[]string{trustedNativeSupervisorPath,poc.NativeSupervisorEvidenceRoot}
 for d:=filepath.Dir(trustedNativeSupervisorPath);;d=filepath.Dir(d){
  paths=append(paths,d);if d=="/"{break}
 }
 for _,p:=range paths{
  if ctx.Err()!=nil{return deny}
  cmd:=exec.CommandContext(ctx,"/bin/ls","-lde",p)
  cmd.Dir="/";cmd.Env=[]string{"PATH=/usr/bin:/bin","LC_ALL=C"}
  raw,err:=cmd.Output()
  if err!=nil || !noAllowACL(string(raw)){return deny}
 }
 return nil
}
func readFullReadinessManifest(path string)(*poc.RunnerTreeManifest,error){
 deny:=errors.New("pinned full runner archive not verified")
 if !filepath.IsAbs(path) || filepath.Clean(path)!=path{return nil,deny}
 canonical,err:=filepath.EvalSymlinks(path)
 if err!=nil || canonical!=path{return nil,deny}
 pkg,err:=poc.PinnedRunnerPackage("darwin","amd64")
 if err!=nil{return nil,deny}
 before,err:=os.Lstat(path)
 if err!=nil || !before.Mode().IsRegular() || before.Size()!=pkg.Size{return nil,deny}
 fd,err:=syscall.Open(path,syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0)
 if err!=nil{return nil,deny}
 f:=os.NewFile(uintptr(fd),path);defer f.Close()
 opened,err:=f.Stat()
 if err!=nil || !sameNativeListenerFile(before,opened){return nil,deny}
 m,err:=poc.DerivePinnedMacX64RunnerManifest(f)
 if err!=nil{return nil,err}
 after,err:=f.Stat();current,pathErr:=os.Lstat(path)
 if err!=nil || pathErr!=nil || !sameNativeListenerFile(opened,after) || !sameNativeListenerFile(opened,current){return nil,deny}
 return m,nil
}
// Extended local check, still no live launch, token or resource mutation.
func InspectNativeFullReadiness(ctx context.Context,stage,supervisorSHA,archive string)(NativeReadiness,error){
 v,err:=InspectNativeReadiness(ctx,stage,supervisorSHA,archive)
 if err!=nil{return v,err}
 if verifyProtectedNativeACL(ctx)!=nil{return v,errors.New("protected ACL check failed")}
 v.ProtectedACLVerified=true
 m,err:=readFullReadinessManifest(archive)
 if err!=nil{return v,fmt.Errorf("full package manifest not verified: %w",err)}
 if m.ListenerDigest()!=v.ListenerSHA{return v,errors.New("full package manifest Listener mismatch")}
 v.PackageManifestEntries=m.EntryCount()
 if err:=poc.VerifyNativeRunnerTree(ctx,m,filepath.Join(nativeRunnerHome,stage,"job-runner"),v.RunnerUID);err!=nil{return v,err}
 if !readinessSlotAvailable(poc.NativeSupervisorEvidenceRoot,stage){return v,errors.New("protected evidence slot changed; retain stage")}
 v.PackageTreeVerified=true
 return v,nil
}
