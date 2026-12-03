//go:build darwin || linux

package sdk

import (
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "os"
 "os/user"
 "path/filepath"
 "reflect"
 "strings"
 "testing"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

func TestNativeSupervisorCommandPlan(t *testing.T){
 b:=poc.NativeJobBinding{RepositoryID:jobProbeRepoID,SetID:7,RunID:99,RequestID:42,RunnerID:5,Label:probeLabel,Commit:reviewedSHA,Stage:"p00-job-stage.Abc12345",ListenerSHA:strings.Repeat("a",64)}
 for _,name:=range []string{"valid","wrong stage","stage traversal","wrong account","wrong home","root UID","root GID","invalid UID","overflow UID","invalid GID","bad digest","wrong repo","nil account"}{t.Run(name,func(t *testing.T){
  binding:=b;stage:=filepath.Join(nativeRunnerHome,b.Stage)
  u:=&user.User{Username:"cifleet",HomeDir:nativeRunnerHome,Uid:"502",Gid:"20"}
  digest:=strings.Repeat("b",64)
  switch name{
  case "wrong stage":stage="/tmp/"+b.Stage
  case "stage traversal":stage=nativeRunnerHome+"/../cifleet/"+b.Stage
  case "wrong account":u.Username="other"
  case "wrong home":u.HomeDir="/tmp"
  case "root UID":u.Uid="0"
  case "root GID":u.Gid="0"
  case "invalid UID":u.Uid="-1"
  case "overflow UID":u.Uid="4294967295"
  case "invalid GID":u.Gid="020"
  case "bad digest":digest="untrusted"
  case "wrong repo":binding.RepositoryID++
  case "nil account":u=nil
  }
  plan,err:=planNativeSupervisorCommand(binding,stage,u,digest)
  if name!="valid"{if err==nil{t.Fatal("invalid plan accepted")};return}
  if err!=nil || plan.executable!=trustedNativeSupervisorPath || plan.directory!="/" ||
   plan.runnerUID!=502 || plan.runnerGID!=20 || plan.supervisorDigest!=digest ||
   len(plan.args)!=4 || plan.args[0]!=trustedNativeSupervisorPath || plan.args[1]!="-supervise-native" ||
   plan.args[2]!=filepath.Join(poc.NativeSupervisorRuntimeRoot,b.Stage) || plan.args[2]==stage || !reflect.DeepEqual(plan.env,[]string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin"}){t.Fatal("wrong plan")}
  var got poc.NativeJobBinding
  if json.Unmarshal([]byte(plan.args[3]),&got)!=nil || got!=b || plan.binding!=b{t.Fatal("wrong binding")}
 })}
}
func TestNativeSupervisorBinaryPin(t *testing.T){
 for _,name:=range []string{"valid","wrong digest","wrong owner","wrong mode","symlink","hardlink","missing","empty","directory"}{t.Run(name,func(t *testing.T){
  dir:=journalRoot(t);path:=filepath.Join(dir,"supervisor")
  data:=[]byte("synthetic supervisor bytes, never executed")
  sum:=sha256.Sum256(data);digest:=hex.EncodeToString(sum[:]);uid:=os.Geteuid()
  if os.WriteFile(path,data,0755)!=nil || os.Chmod(path,0755)!=nil{t.Fatal("fixture")}
  switch name{
  case "wrong digest":digest=strings.Repeat("a",64)
  case "wrong owner":uid++
  case "wrong mode":if os.Chmod(path,0775)!=nil{t.Fatal("fixture")}
  case "symlink":if os.Rename(path,path+".old")!=nil || os.Symlink(path+".old",path)!=nil{t.Fatal("fixture")}
  case "hardlink":if os.Link(path,path+".link")!=nil{t.Fatal("fixture")}
  case "missing":if os.Remove(path)!=nil{t.Fatal("fixture")}
  case "empty":if os.Truncate(path,0)!=nil{t.Fatal("fixture")}
  case "directory":path=dir
  }
  if (verifySupervisorBinary(path,digest,uid)==nil)!=(name=="valid"){t.Fatal("unexpected binary pin result")}
 })}
}
func TestNativeSupervisorAncestorGate(t *testing.T){
 if trustedSupervisorAncestors("relative") || trustedSupervisorAncestors("/tmp/../tmp/supervisor"){t.Fatal("invalid path accepted")}
 dir:=journalRoot(t)
 if os.Chmod(dir,0777)!=nil{t.Fatal("fixture")}
 if trustedSupervisorAncestors(filepath.Join(dir,"supervisor")){t.Fatal("writable ancestor accepted")}
}
