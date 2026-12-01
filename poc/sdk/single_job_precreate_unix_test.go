//go:build darwin || linux

package sdk

import (
 "context"
 "encoding/json"
 "os"
 "path/filepath"
 "testing"
)

func TestPreCreationJournal(t *testing.T){
 ctx:=context.Background()
 root:=journalRoot(t)
 j,err:=reserveBeforeCreation(root,probeLabel,reviewedSHA)
 if err!=nil{t.Fatal(err)}
 if _,err=reserveBeforeCreation(root,probeLabel,reviewedSHA);err==nil{t.Fatal("duplicate slot")}
 if err=j.creationStep(ctx,"dispatch_intent",7,0);err==nil{t.Fatal("dispatch before create")}
 for _,step:=range []struct{phase string;set int;run int64}{
  {"create_intent",0,0},{"set_created",7,0},{"dispatch_intent",7,0},{"reserved",7,99},
 }{
  if err=j.creationStep(ctx,step.phase,step.set,step.run);err!=nil{t.Fatal(err)}
  if err=j.creationStep(ctx,step.phase,step.set,step.run);err==nil{t.Fatal("replayed step")}
 }
 n:=journalRead(t,j.dir,5)
 if n.Phase!="reserved"{t.Fatal("missing reservation")}
 raw,err:=os.ReadFile(filepath.Join(j.dir,"000001.json"))
 var initial jobJournalRecord
 if err!=nil || json.Unmarshal(raw,&initial)!=nil || initial.SetID!=0 || initial.RunID!=0 || initial.Phase!="pre_create"{t.Fatal("invalid initial record")}
}
func TestPreCreationJournalFailure(t *testing.T){
 ctx:=context.Background()
 root:=journalRoot(t)
 j,err:=reserveBeforeCreation(root,probeLabel,reviewedSHA)
 if err!=nil{t.Fatal(err)}
 if err=os.WriteFile(filepath.Join(j.dir,"000002.json"),[]byte("existing"),0600);err!=nil{t.Fatal(err)}
 if j.creationStep(ctx,"create_intent",0,0)==nil || !j.failed{t.Fatal("write failure accepted")}
 if j.creationStep(ctx,"create_intent",0,0)==nil{t.Fatal("write replay")}
 if _,err=reserveBeforeCreation(root,probeLabel,reviewedSHA);err==nil{t.Fatal("slot reopened")}
}
