//go:build darwin || linux

package sdk

import (
 "context"
 "encoding/json"
 "errors"
 "io"
 "net/http"
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

func TestJournaledDispatch(t *testing.T){
 for _,tc:=range []struct{name string;pre,posts,reads int;phase string;want bool}{
  {"success",1,1,1,"reserved",true},
  {"no approval",0,0,0,"set_created",false},
  {"shared token",0,0,0,"set_created",false},
  {"caller set",0,0,0,"set_created",false},
  {"intent write fails",0,0,0,"set_created",false},
  {"preflight denied",1,0,0,"dispatch_intent",false},
  {"changed workflow",1,0,0,"dispatch_intent",false},
  {"unknown POST",1,1,0,"dispatch_intent",false},
  {"legacy 204",1,1,0,"dispatch_intent",false},
  {"redirect",1,1,0,"dispatch_intent",false},
  {"wrong receipt URL",1,1,0,"dispatch_intent",false},
  {"zero run ID",1,1,0,"dispatch_intent",false},
  {"receipt write fails",1,1,0,"dispatch_intent",false},
  {"run read fails",1,1,1,"dispatch_received",false},
  {"wrong commit",1,1,1,"dispatch_received",false},
  {"wrong run ID",1,1,1,"dispatch_received",false},
  {"final write fails",1,1,1,"dispatch_received",false},
 }{t.Run(tc.name,func(t *testing.T){
  ctx:=context.Background()
  // Fixture of the already verified journal; creation is separately
  // exercised through the real SDK HTTP contract in TestJournaledSetCreation.
  j,err:=createJobSlot(journalRoot(t),jobJournalRecord{Version:1,RepositoryID:jobProbeRepoID,SetID:7,Label:probeLabel,Commit:reviewedSHA,Phase:"set_created",APICreation:tc.name!="caller set",SetAPIVerified:tc.name!="caller set"})
  if err!=nil{t.Fatal(err)}
  for name,seq:=range map[string]string{"intent write fails":"000002.json","receipt write fails":"000003.json","final write fails":"000004.json"}{
   if tc.name==name && os.WriteFile(filepath.Join(j.dir,seq),[]byte("existing"),0600)!=nil{t.Fatal("fixture")}
  }
  pre,posts,reads:=0,0,0
  preflight:=func(_ context.Context,w,r,sha string)([]byte,error){
   pre++
   if w!="write-token" || r!="read-token" || sha!=reviewedSHA || j.record.Phase!="dispatch_intent"{t.Error("wrong preflight")}
   if tc.name=="preflight denied"{return nil,errors.New("denied")}
   if tc.name=="changed workflow"{return []byte("modified"),nil}
   return reviewedJobWorkflow,nil
  }
  read:=func(_ context.Context,id int64,sha string)(poc.JobRunRead,error){
   reads++
   if id!=99 || sha!=reviewedSHA || j.record.Phase!="dispatch_received" || j.record.RunID!=99{t.Error("read before receipt")}
   e:=admissionEvidence()
   if tc.name=="run read fails"{return e,errors.New("unavailable")}
   if tc.name=="wrong commit"{e.HeadSHA=strings.Repeat("a",40)}
   if tc.name=="wrong run ID"{e.RunID++}
   return e,nil
  }
  rt:=jobRT(func(r *http.Request)(*http.Response,error){
   posts++
   b,err:=io.ReadAll(r.Body);_ = r.Body.Close()
   want,_:=json.Marshal(struct{Ref string `json:"ref"`;Inputs map[string]string `json:"inputs"`}{"main",map[string]string{"nonce":strings.TrimPrefix(probeLabel,"ci-fleet-p00-job-")}})
   if err!=nil || string(b)!=string(want) || r.Method!="POST" || r.URL.String()!=jobDispatchURL ||
    r.Header.Get("Authorization")!="Bearer write-token" || r.Header.Get("X-GitHub-Api-Version")!=jobDispatchVersion ||
    r.Header.Get("Content-Type")!="application/json" || r.GetBody!=nil ||
    j.record.Phase!="dispatch_intent" || j.record.Sequence!=2{t.Error("unsafe POST")}
   if tc.name=="unknown POST"{return nil,errors.New("ambiguous")}
   if tc.name=="legacy 204"{return syntheticResponse(204,nil),nil}
   if tc.name=="redirect"{resp:=syntheticResponse(307,nil);resp.Header.Set("Location","https://evil.invalid/dispatch");return resp,nil}
   id:=99;if tc.name=="zero run ID"{id=0}
   url:="https://api.github.com/repos/"+jobProbeOwner+"/"+jobProbeRepo+"/actions/runs/99"
   if tc.name=="wrong receipt URL"{url="https://evil.invalid/runs/99"}
   return syntheticResponse(200,map[string]any{"workflow_run_id":id,"run_url":url,"html_url":sandboxConfigURL+"/actions/runs/99"}),nil
  })
  token:="read-token";if tc.name=="shared token"{token="write-token"}
  err=dispatchSingleJobJournaled(ctx,j,rt,"write-token",token,preflight,read,tc.name!="no approval")
  if (err==nil)!=tc.want || pre!=tc.pre || posts!=tc.posts || reads!=tc.reads || j.record.Phase!=tc.phase || j.record.DispatchAPIVerified!=tc.want{
   t.Fatalf("unexpected result: success=%v pre=%d posts=%d reads=%d phase=%s",err==nil,pre,posts,reads,j.record.Phase)
  }
  if tc.phase!="set_created"{
   if dispatchSingleJobJournaled(ctx,j,rt,"write-token","read-token",preflight,read,true)==nil || posts!=tc.posts || reads!=tc.reads || pre!=tc.pre{t.Fatal("dispatch replay")}
   if j.creationStep(ctx,"reserved",7,99)==nil{t.Fatal("caller ID bypass")}
  }
  if tc.want{
   n:=journalRead(t,j.dir,4)
   if !n.DispatchAPIVerified || !n.SetAPIVerified || n.Phase!="reserved"{t.Fatal("missing dispatch proof")}
  }
 })}
}
