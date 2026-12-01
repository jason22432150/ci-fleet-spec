//go:build darwin || linux

package sdk

import (
 "context"
 "encoding/json"
 "fmt"
 "os"
 "path/filepath"
 "strings"
 "net/http"
 "testing"

 "github.com/actions/scaleset"
 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

func journalRoot(t *testing.T)string{
 t.Helper()
 root,err:=filepath.EvalSymlinks(t.TempDir());if err!=nil{t.Fatal(err)}
 if err=os.Chmod(root,0700);err!=nil{t.Fatal(err)}
 return root
}
func journalRead(t *testing.T,dir string,seq int)jobJournalRecord{
 t.Helper()
 path:=filepath.Join(dir,fmt.Sprintf("%06d.json",seq))
 info,err:=os.Lstat(path);if err!=nil || !info.Mode().IsRegular() || info.Mode().Perm()!=0600{t.Fatal("journal file metadata")}
 raw,err:=os.ReadFile(path);if err!=nil{t.Fatal("journal read")}
 if strings.Contains(string(raw),"synthetic") || strings.Contains(string(raw),"https://"){t.Fatal("unexpected secret or URL")}
 var n jobJournalRecord
 if json.Unmarshal(raw,&n)!=nil || n.Sequence!=seq || n.RepositoryID!=jobProbeRepoID || n.RunID!=99 || n.SetID!=7 || n.Label!=probeLabel || n.Commit!=reviewedSHA{t.Fatal("wrong journal record")}
 return n
}
func TestJobJournalReservation(t *testing.T){
 root:=journalRoot(t)
 p,_:=newSingleJobProbe(99,probeLabel);g,_:=testJobGate(t,200)
 j,err:=reserveJobJournal(root,p,g,reviewedSHA);if err!=nil{t.Fatal(err)}
 if n:=journalRead(t,j.dir,1);n.Phase!="reserved"{t.Fatal("reservation missing")}
 if _,err=reserveJobJournal(root,p,g,reviewedSHA);err==nil{t.Fatal("duplicate reservation")}
 // Another run cannot replace the active slot either.
 p2,_:=newSingleJobProbe(100,probeLabel)
 if _,err=reserveJobJournal(root,p2,g,reviewedSHA);err==nil{t.Fatal("restart reservation reused")}
}
func TestJobJournalInvalidRoot(t *testing.T){
 root:=journalRoot(t)
 p,_:=newSingleJobProbe(99,probeLabel);g,_:=testJobGate(t,200)
 if err:=os.Chmod(root,0755);err!=nil{t.Fatal(err)}
 if _,err:=reserveJobJournal(root,p,g,reviewedSHA);err==nil{t.Fatal("public root accepted")}
 if err:=os.Chmod(root,0700);err!=nil{t.Fatal(err)}
 alias:=filepath.Join(journalRoot(t),"alias")
 if err:=os.Symlink(root,alias);err!=nil{t.Fatal(err)}
 if _,err:=reserveJobJournal(alias,p,g,reviewedSHA);err==nil{t.Fatal("symlink root accepted")}
 if _,err:=os.Stat(filepath.Join(root,activeJobDirectory));!os.IsNotExist(err){t.Fatal("unexpected reservation")}
}
func TestJournaledAdmission(t *testing.T){
 for _,tc:=range []struct{name string;intentCollision,confirmCollision,ambiguous bool;wantPosts int;want bool}{
  {name:"success",wantPosts:1,want:true},
  {name:"intent write failed",intentCollision:true},
  {name:"confirmation write failed",confirmCollision:true,wantPosts:1},
  {name:"acquire ambiguous",ambiguous:true,wantPosts:1},
 }{t.Run(tc.name,func(t *testing.T){
  ctx:=context.Background();root:=journalRoot(t)
  p,_:=newSingleJobProbe(99,probeLabel);g,_:=testJobGate(t,200)
  h:=&admissionSession{s:scaleset.RunnerScaleSetSession{SessionID:[16]byte{1},RunnerScaleSet:&scaleset.RunnerScaleSet{ID:7,Name:probeLabel,RunnerGroupID:1},MessageQueueURL:testQueue,MessageQueueAccessToken:"synthetic"},gate:g,msg:probeMessage(),failAcquire:tc.ambiguous}
  j,err:=reserveJobJournal(root,p,g,reviewedSHA);if err!=nil{t.Fatal(err)}
  if tc.intentCollision || tc.confirmCollision{
   seq:=2;if tc.confirmCollision{seq=3}
   if err=os.WriteFile(filepath.Join(j.dir,fmt.Sprintf("%06d.json",seq)),[]byte("existing"),0600);err!=nil{t.Fatal(err)}
  }
  read:=func(context.Context,int64,string)(poc.JobRunRead,error){return admissionEvidence(),nil}
  err=acquireSingleJobJournaled(ctx,p,g,h,read,reviewedSHA,j)
  if (err==nil)!=tc.want || h.acquires!=tc.wantPosts{t.Fatal("unsafe journal admission")}
  if tc.wantPosts==1 && journalRead(t,j.dir,2).Phase!="acquire_intent"{t.Fatal("missing intent")}
  if tc.want{
   if journalRead(t,j.dir,3).Phase!="acquired"{t.Fatal("missing confirmed acquisition")}
  }else if !p.quarantined{t.Fatal("failed acquisition not quarantined")}
  if _,err=reserveJobJournal(root,p,g,reviewedSHA);err==nil{t.Fatal("reservation reused")}
  if acquireSingleJobJournaled(ctx,p,g,h,read,reviewedSHA,j)==nil || h.acquires!=tc.wantPosts{t.Fatal("replayed acquisition")}
 })}
}
func TestJournaledCheckpoint(t *testing.T){
 for _,fail:=range []bool{false,true}{t.Run(fmt.Sprint(fail),func(t *testing.T){
  ctx:=context.Background()
  p,_:=newSingleJobProbe(99,probeLabel);g,_:=testJobGate(t,200)
  h:=&admissionSession{s:scaleset.RunnerScaleSetSession{SessionID:[16]byte{1},RunnerScaleSet:&scaleset.RunnerScaleSet{ID:7,Name:probeLabel,RunnerGroupID:1},MessageQueueURL:testQueue,MessageQueueAccessToken:"synthetic"},gate:g,msg:probeMessage()}
  j,err:=reserveJobJournal(journalRoot(t),p,g,reviewedSHA);if err!=nil{t.Fatal(err)}
  read:=func(context.Context,int64,string)(poc.JobRunRead,error){return admissionEvidence(),nil}
  if acquireSingleJobJournaled(ctx,p,g,h,read,reviewedSHA,j)!=nil || p.bindRunner(5,probeRunner)!=nil{t.Fatal("setup")}
  s,err:=newJobEventState(p);if err!=nil{t.Fatal(err)}
  calls:=0
  e,err:=newJobEventTransport(jobRT(func(r *http.Request)(*http.Response,error){
   calls++
   if journalRead(t,j.dir,4).Phase!="ack_intent"{t.Fatal("ack before disk record")}
   return syntheticResponse(204,nil),nil
  }),g,s);if err!=nil{t.Fatal(err)}
  a:=&fakeEventAcker{g:e,s:h.s}
  if fail{if err=os.WriteFile(filepath.Join(j.dir,"000004.json"),[]byte("existing"),0600);err!=nil{t.Fatal(err)}}
  err=e.ack(ctx,a,j.saver(p,g,reviewedSHA))
  if fail{if err==nil || calls!=0 || !p.quarantined{t.Fatal("ack after disk failure")};return}
  if err!=nil || calls!=1 || s.cursor!=1{t.Fatal("ack not confirmed")}
  n:=journalRead(t,j.dir,4)
  if n.RunnerID!=5 || n.MessageID!=1 || n.Phase!="ack_intent"{t.Fatal("wrong checkpoint")}
  if j.checkpoint(ctx,p,g,reviewedSHA,jobEventCheckpoint{RunID:99,RequestID:42,MessageID:1})==nil{t.Fatal("checkpoint replay")}
 })}
}
