//go:build darwin

package poc

import (
 "bytes"
 "context"
 "errors"
 "io"
 "os"
 "os/exec"
 "os/user"
 "path/filepath"
 "strconv"
 "strings"
 "syscall"
 "time"
)

const nativeRuntimeListRights="list,search,readattr,readextattr,readsecurity"
const nativeRuntimeACLMax=65536

// Check exact named ACL, not just mode bits. Ignore only the presentation
// order of comma-separated rights. Never accept extra ACEs or inheritance.
func nativeRuntimeACLMatches(raw string,account,rights string)bool{
 if len(raw)==0 || len(raw)>nativeRuntimeACLMax || !strings.HasSuffix(raw,"\n"){return false}
 lines:=strings.Split(strings.TrimSuffix(raw,"\n"),"\n")
 if len(lines)==0 || len(lines[0])<11{return false}
 if rights==""{return len(lines)==1 && lines[0][10]!='+'}
 if len(lines)!=2 || lines[0][10]!='+'{return false}
 fields:=strings.Fields(lines[1])
 if len(fields)!=4 || fields[0]!="0:" || fields[1]!="user:"+account || fields[2]!="allow"{return false}
 expected:=strings.Split(rights,",")
 observed:=strings.Split(fields[3],",")
 if len(expected)!=len(observed){return false}
 seen:=map[string]bool{}
 for _,v:=range observed{if seen[v]{return false};seen[v]=true}
 for _,v:=range expected{if !seen[v]{return false}}
 return true
}

type nativeACLBuffer struct{data bytes.Buffer}
func(b *nativeACLBuffer)Write(p []byte)(int,error){
 if len(p)>nativeRuntimeACLMax-b.data.Len(){return 0,errors.New("ACL observation exceeds limit")}
 return b.data.Write(p)
}

func inspectNativeRuntimeACL(ctx context.Context,path,account,rights string)bool{
 bounded,cancel:=context.WithTimeout(ctx,5*time.Second);defer cancel()
 cmd:=exec.CommandContext(bounded,"/bin/ls","-lde",path)
 cmd.Env=[]string{"PATH=/usr/bin:/bin","LC_ALL=C"};cmd.Dir="/"
 var b nativeACLBuffer
 cmd.Stdout=&b;cmd.Stderr=io.Discard
 return cmd.Run()==nil && nativeRuntimeACLMatches(b.data.String(),account,rights)
}

func nativeRuntimeAccountMatches(account string,owner nativeRuntimeOwner)bool{
 // Fixed names only; daemon is reserved for hosted synthetic fixtures.
 if account!="cifleet" && account!="daemon"{return false}
 if !owner.valid() || owner.uid==0 || owner.gid==0 || owner.gid==80{return false}
 u,err:=user.Lookup(account)
 if err!=nil || u.Username!=account || u.Uid!=strconv.Itoa(owner.uid) || u.Gid!=strconv.Itoa(owner.gid){return false}
 if account=="daemon"{return owner.gid==1}
 if u.HomeDir!="/Users/cifleet"{return false}
 groups,err:=u.GroupIds()
 if err!=nil{return false}
 for _,g:=range groups{if g=="0" || g=="80"{return false}}
 return true
}

// Hosted-only wrapper. Production-shaped publication uses its own fixed
// host, protected approval and archive gates; neither is a launch permit.
func configureNativeRuntimeACL(ctx context.Context,m *RunnerTreeManifest,parent,name,account string,owner nativeRuntimeOwner)error{
 deny:=errors.New("runtime ACL candidate not verified; retain reservation")
 if ctx.Err()!=nil || os.Getuid()!=0 || os.Geteuid()!=0 ||
  !nativeRuntimeAccountMatches(account,owner) || !filepath.IsAbs(parent) || filepath.Clean(parent)!=parent ||
  parent==NativeSupervisorEvidenceRoot || strings.HasPrefix(parent,NativeSupervisorEvidenceRoot+"/") ||
  filepath.Base(name)!=name || name=="." || name==".." || name==""{return deny}
 canonical,err:=filepath.EvalSymlinks(parent)
 if err!=nil || canonical!=parent{return deny}
 // Restrict the current integration to the explicit disposable hosted
 // fixture. A real runtime namespace needs a separately reviewed entry.
 if account!="daemon" || os.Getenv("P00_HOSTED_PRIVATE_RUNTIME_FIXTURE")!="1" ||
  !NativeStageNameValid(filepath.Base(parent)) || name!="job-runner"{return deny}
 namespace:=filepath.Dir(parent)
 base:=filepath.Dir(namespace)
 if filepath.Base(namespace)!="runtime" || filepath.Dir(base)!="/private/tmp" ||
  !strings.HasPrefix(filepath.Base(base),"cifleet-private-runtime-"){return deny}
 return configureNativeRuntimeACLAt(ctx,m,namespace,filepath.Join(base,"evidence"),filepath.Base(parent),account,owner,func()bool{return ctx.Err()==nil})
}

// Fixed nonsecret phases; never include subprocess output, filesystem paths,
 // or credentials in a failure.
type nativeRuntimeACLFailure string
func(e nativeRuntimeACLFailure)Error()string{
 return "runtime ACL candidate not verified ("+string(e)+"); retain reservation"
}

// Read-only pre-reservation checks shared with the retained-fixture review.
 // No ACL grant, publication reservation, subprocess execution from the
 // payload or permission to launch. Caller establishes trusted ancestors.
func inspectNativePrivateRuntimeACL(ctx context.Context,m *RunnerTreeManifest,namespace,evidence,stage,account string,owner nativeRuntimeOwner)error{
 return inspectNativePrivateRuntimeACLKind(ctx,m,namespace,evidence,stage,account,owner,false)
}
func inspectNativePrivateRuntimeACLKind(ctx context.Context,m *RunnerTreeManifest,namespace,evidence,stage,account string,owner nativeRuntimeOwner,versionOnly bool)error{
 phase:="guard"
 deny:=func()error{return nativeRuntimeACLFailure(phase)}
 if ctx.Err()!=nil || os.Getuid()!=0 || os.Geteuid()!=0 ||
  !NativeStageNameValid(stage) || !nativeRuntimeNamespaceClear(m) ||
  !nativeRuntimeAccountMatches(account,owner) ||
  filepath.Base(namespace)!="runtime" || filepath.Base(evidence)!="evidence" ||
  filepath.Dir(namespace)!=filepath.Dir(evidence){return deny()}
 phase="directory_metadata"
 base:=filepath.Dir(namespace)
 parent:=filepath.Join(namespace,stage)
 name:="job-runner"
 root:=filepath.Join(parent,name)
 for _,p:=range []string{base,namespace,evidence,parent,root}{
  canonical,err:=filepath.EvalSymlinks(p)
  if err!=nil || canonical!=p{return deny()}
  info,err:=os.Lstat(p)
  if err!=nil || !info.IsDir() || info.Mode().Perm()&0022!=0{return deny()}
  st,ok:=info.Sys().(*syscall.Stat_t)
  if !ok || st.Uid!=0{return deny()}
  if (p==parent || p==root || p==evidence) && info.Mode()!=os.ModeDir|0700{return deny()}
  if (p==base || p==namespace) && info.Mode()!=os.ModeDir|0755{return deny()}
 }
 phase="private_inventory"
 entries,err:=os.ReadDir(parent)
 if err!=nil || len(entries)!=1 || entries[0].Name()!=name || !entries[0].IsDir(){return deny()}
 phase="private_tree"
 if verifyRunnerTreeLayoutKind(ctx,m,root,0,true,&owner,false,versionOnly)!=nil{return deny()}
 phase="private_metadata_acl"
 // No inherited or preexisting ACLs on the directories or placeholders.
 for _,p:=range []string{base,namespace,evidence,parent,root}{
  if !inspectNativeRuntimeACL(ctx,p,account,""){return deny()}
 }
 for _,n:=range nativeLayoutPlaceholders(versionOnly){
  if !inspectNativeRuntimeACL(ctx,filepath.Join(root,n),account,""){return deny()}
 }
 // Also reject preexisting ACL on every regular file and directory in
 // the sealed payload. Never follow a manifest symlink via ls.
 phase="payload_acl"
 if !inspectNativePayloadEmptyACL(ctx,m,root){return deny()}
 return nil
}

// Private shared mutation seam. Caller has checked the fixed production or
// synthetic namespace, protected ancestors and authority. Recheck the
// supplied guard before reservation and again before exposing the slot.
// Failure retains the fence and all partial ACL state; never roll back or
// grant on a shared ancestor.
func configureNativeRuntimeACLAt(ctx context.Context,m *RunnerTreeManifest,namespace,evidence,stage,account string,owner nativeRuntimeOwner,allowed func()bool)error{
 return configureNativeRuntimeACLKind(ctx,m,namespace,evidence,stage,account,owner,allowed,false)
}

// For now version-only exposure is hosted synthetic only. The future fixed
// operator diagnostic must establish its own distinct executable authority.
func configureHostedNativeVersionOnlyACL(ctx context.Context,m *RunnerTreeManifest,namespace,evidence,stage string,owner nativeRuntimeOwner,allowed func()bool)error{
 base:=filepath.Dir(namespace)
 if os.Getenv("P00_HOSTED_PRIVATE_RUNTIME_FIXTURE")!="1" ||
  filepath.Dir(base)!="/private/tmp" || !strings.HasPrefix(filepath.Base(base),"cifleet-version-only-") ||
  filepath.Join(base,"evidence")!=evidence || !nativeRuntimeAccountMatches("daemon",owner){
  return nativeRuntimeACLFailure("guard")
 }
 return configureNativeRuntimeACLKind(ctx,m,namespace,evidence,stage,"daemon",owner,allowed,true)
}
func configureNativeRuntimeACLKind(ctx context.Context,m *RunnerTreeManifest,namespace,evidence,stage,account string,owner nativeRuntimeOwner,allowed func()bool,versionOnly bool)error{
 if allowed==nil{return nativeRuntimeACLFailure("guard")}
 if err:=inspectNativePrivateRuntimeACLKind(ctx,m,namespace,evidence,stage,account,owner,versionOnly);err!=nil{return err}
 phase:="publication_guard"
 deny:=func()error{return nativeRuntimeACLFailure(phase)}
 parent:=filepath.Join(namespace,stage)
 root:=filepath.Join(parent,"job-runner")
 grant:=func(path,rights string)bool{
  bounded,cancel:=context.WithTimeout(ctx,5*time.Second);defer cancel()
  cmd:=exec.CommandContext(bounded,"/bin/chmod","+a","user:"+account+" allow "+rights,path)
  cmd.Dir="/";cmd.Env=[]string{"PATH=/usr/bin:/bin","LC_ALL=C"}
  cmd.Stdout,cmd.Stderr=io.Discard,io.Discard
  return cmd.Run()==nil && inspectNativeRuntimeACL(ctx,path,account,rights)
 }
 // Consume a single P00-wide publication reservation before ANY ACL
 // change. The protected synthetic evidence sibling is never published.
 // This is not a reusable lease; even partial failure retains the fence.
 phase="publication_guard"
 if !allowed(){return deny()}
 phase="publication_evidence_acl"
 if !inspectNativeRuntimeACL(ctx,evidence,account,""){return deny()}
 phase="publication_reservation"
 if reserveNativeRuntimePublicationKind(ctx,evidence,filepath.Base(parent),m.ListenerDigest(),owner,0,versionOnly)!=nil{return deny()}
 phase="root_acl"
 if !grant(root,nativeRuntimeListRights){return deny()}
 phase="placeholder_acl"
 for _,n:=range nativeLayoutPlaceholders(versionOnly){
  if !nativeRuntimeDirectory(n) && !grant(filepath.Join(root,n),"delete"){return deny()}
 }
 phase="post_grant_tree_identity"
 if verifyRunnerTreeLayoutKind(ctx,m,root,0,true,&owner,false,versionOnly)!=nil ||
  !nativeRuntimeAccountMatches(account,owner) || ctx.Err()!=nil{return deny()}
 phase="exposure_guard"
 if !allowed(){return deny()}
 // The single-slot parent is exposed last. No shared evidence ACL.
 phase="stage_acl"
 if !grant(parent,nativeRuntimeListRights){return deny()}
 phase="published_verification"
 if verifyPublishedNativeRuntimeKind(ctx,m,namespace,evidence,stage,account,owner,versionOnly)!=nil{return deny()}
 return nil
}
