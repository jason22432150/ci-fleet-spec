//go:build darwin || linux

package sdk

import (
 "encoding/json"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

func TestNativeApprovalPublication(t *testing.T){
 now:=time.Now()
 b:=poc.NativeJobBinding{RepositoryID:jobProbeRepoID,SetID:7,RunID:99,RequestID:42,RunnerID:5,Label:probeLabel,Commit:reviewedSHA,Stage:"p00-job-stage.Abc12345",ListenerSHA:strings.Repeat("a",64)}
 for _,name:=range []string{"valid","expired","existing","symlink","consumed","public parent","invalid binding"}{t.Run(name,func(t *testing.T){
  root:=journalRoot(t)
  a:=poc.NativeLaunchApproval{Protocol:poc.NativeLaunchApprovalProtocol,Binding:b,SupervisorSHA:strings.Repeat("b",64),RunnerUID:502,RunnerGID:20,IssuedUnix:now.Unix()-1,ExpiresUnix:now.Unix()+60}
  path:=filepath.Join(root,b.Stage+".approval.json")
  switch name{
  case "expired":a.ExpiresUnix=now.Unix()
  case "existing":if os.WriteFile(path,[]byte("retain"),0600)!=nil{t.Fatal("fixture")}
  case "symlink":if os.Symlink(filepath.Join(root,"missing"),path)!=nil{t.Fatal("fixture")}
  case "consumed":if os.Mkdir(filepath.Join(root,b.Stage),0700)!=nil{t.Fatal("fixture")}
  case "public parent":if os.Chmod(root,0755)!=nil{t.Fatal("fixture")}
  case "invalid binding":a.Binding.RunID=0
  }
  err:=writeNativeApprovalExclusive(root,a,now)
  if (err==nil)!=(name=="valid"){t.Fatal("publication decision")}
  if name=="existing"{raw,_:=os.ReadFile(path);if string(raw)!="retain"{t.Fatal("overwritten")}}
  if name!="valid"{return}
  raw,err:=os.ReadFile(path);expected,_:=json.Marshal(a)
  info,statErr:=os.Lstat(path)
  if err!=nil || statErr!=nil || info.Mode()!=0600 || string(raw)!=string(expected)+"\n"{t.Fatal("approval format")}
  if writeNativeApprovalExclusive(root,a,now)==nil{t.Fatal("replay")}
 })}
}
