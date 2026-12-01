package sdk

import (
 "testing"
 "time"
 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

func TestTerminalEvidenceBinding(t *testing.T){
 now:=time.Now()
 for _,tc:=range []struct{name string;edit func(*singleJobProbe,*poc.JobTerminalRead);want bool}{
  {name:"success",want:true},
  {name:"failed job still terminal",want:true,edit:func(p *singleJobProbe,e *poc.JobTerminalRead){e.Conclusion="failure";e.Run.Conclusion="failure"}},
  {name:"unknown outcome",edit:func(p *singleJobProbe,e *poc.JobTerminalRead){e.Conclusion="unknown";e.Run.Conclusion="unknown"}},
  {name:"wrong runner",edit:func(p *singleJobProbe,e *poc.JobTerminalRead){e.RunnerID++}},
  {name:"wrong run",edit:func(p *singleJobProbe,e *poc.JobTerminalRead){e.Run.RunID++}},
  {name:"wrong label",edit:func(p *singleJobProbe,e *poc.JobTerminalRead){e.Label="other"}},
  {name:"modified workflow",edit:func(p *singleJobProbe,e *poc.JobTerminalRead){e.Run.Workflow=[]byte("modified")}},
  {name:"stale",edit:func(p *singleJobProbe,e *poc.JobTerminalRead){e.ObservedAt=now.Add(-31*time.Second)}},
  {name:"future",edit:func(p *singleJobProbe,e *poc.JobTerminalRead){e.ObservedAt=now.Add(time.Second)}},
  {name:"no event completion",edit:func(p *singleJobProbe,e *poc.JobTerminalRead){p.completed=false}},
  {name:"quarantined",edit:func(p *singleJobProbe,e *poc.JobTerminalRead){p.quarantined=true}},
 }{t.Run(tc.name,func(t *testing.T){
  p,_:=newSingleJobProbe(99,probeLabel)
  p.acquired=true;p.started=true;p.completed=true;p.runnerID=5;p.runnerName=probeRunner
  r:=admissionEvidence();r.Status="completed";r.Conclusion="success"
  e:=poc.JobTerminalRead{Run:r,RESTJobID:123,RunnerID:5,RunnerName:probeRunner,Label:probeLabel,Conclusion:"success",ObservedAt:now}
  if tc.edit!=nil{tc.edit(p,&e)}
  if terminalMatches(p,reviewedSHA,e,now)!=tc.want{t.Fatal("incorrect terminal decision")}
 })}
}
