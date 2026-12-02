//go:build darwin || linux

package sdk

import (
 "context"
 "errors"
 "os"
 "os/exec"
 "os/user"
 "runtime"
 "slices"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

// Internal root command factory. The operator must independently approve
// the exact acquired job. Root UID alone is not that consent. No live CLI
// calls this factory. The supervisor live mode remains unreachable.
func prepareRootNativeSupervisorCommand(ctx context.Context,j *jobJournal,p *nativeAdmissionPermit,a poc.NativeLaunchApproval)(*exec.Cmd,error){
 deny:=errors.New("root native command preparation denied")
 if j==nil || p==nil || ctx.Err()!=nil || runtime.GOOS!="darwin" ||
  runtime.GOARCH!="amd64" || os.Getuid()!=0 || os.Geteuid()!=0{return nil,deny}
 j.mu.Lock()
 if j.failed || p!=j.admissionPermit || p.journal!=j || j.record.Phase!="jit_verified" ||
  j.record.NativeBinding==nil || j.nativeApprovedCommand!=nil ||
  j.record.NativeLaunchApprovalIntent!=nil || !j.nativeStageReadyLocked(){
  j.mu.Unlock();return nil,deny
 }
 b:=*j.record.NativeBinding;pre:=p.approval;stage:=j.nativeStage.path;uid:=j.nativeStage.uid
 j.mu.Unlock()
 if !a.Matches(b,pre.SupervisorSHA,pre.RunnerUID,pre.RunnerGID,time.Now()){return nil,deny}
 u,err:=user.Lookup("cifleet");if err!=nil{return nil,deny}
 groups,err:=u.GroupIds();if err!=nil{return nil,deny}
 for _,g:=range groups{if g=="0" || g=="80"{return nil,deny}}
 plan,err:=buildPinnedNativeSupervisorPlan(b,stage,uid,pre.SupervisorSHA)
 if err!=nil || plan.runnerUID!=pre.RunnerUID || plan.runnerGID!=pre.RunnerGID{return nil,deny}
 cmd:=exec.Command(plan.executable,plan.args[1:]...)
 cmd.Dir=plan.directory;cmd.Env=append([]string(nil),plan.env...)
 if !unusedSupervisorCommand(cmd) || publishNativeLaunchApproval(ctx,j,p,a)!=nil{return nil,deny}
 j.mu.Lock();defer j.mu.Unlock()
 if j.failed || j.record.Phase!="jit_verified" || j.nativeApprovedCommand!=nil ||
  j.record.NativeLaunchApprovalIntent==nil || *j.record.NativeLaunchApprovalIntent!=a ||
  !j.record.NativeLaunchApprovalPublished || ctx.Err()!=nil{return nil,deny}
 j.nativeApprovedCommand=cmd
 return cmd,nil
}

// Under journal lock, immediately before Start. The synthetic fixture path
// never targets the installed executable. A recorded approval intent
// forbids all other commands, even a copied exec.Cmd.
func(j *jobJournal)rootNativeCommandReadyLocked(cmd *exec.Cmd)bool{
 n:=j.record
 if cmd==nil{return false}
 if n.NativeLaunchApprovalIntent==nil{
  return cmd.Path!=trustedNativeSupervisorPath && !n.NativeLaunchApprovalPublished && j.nativeApprovedCommand==nil
 }
 a:=n.NativeLaunchApprovalIntent
 if !n.NativeLaunchApprovalPublished || j.nativeApprovedCommand!=cmd ||
  !unusedSupervisorCommand(cmd) || n.NativeBinding==nil || j.admissionPermit==nil ||
  os.Getuid()!=0 || os.Geteuid()!=0 || runtime.GOOS!="darwin" || runtime.GOARCH!="amd64"{return false}
 pre:=j.admissionPermit.approval
 if !a.Matches(*n.NativeBinding,pre.SupervisorSHA,pre.RunnerUID,pre.RunnerGID,time.Now()){return false}
 args,err:=poc.NativeSupervisorLaunchArgs(*n.NativeBinding)
 return err==nil && cmd.Path==trustedNativeSupervisorPath &&
  slices.Equal(cmd.Args,append([]string{trustedNativeSupervisorPath},args...)) &&
  cmd.Dir=="/" && slices.Equal(cmd.Env,[]string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin"}) &&
  trustedSupervisorAncestors(trustedNativeSupervisorPath) &&
  verifySupervisorBinary(trustedNativeSupervisorPath,pre.SupervisorSHA,0)==nil
}
