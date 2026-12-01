package poc

import (
 "context"
 "errors"
 "net/http"
 "regexp"
 "strconv"
 "strings"
 "time"
)

var terminalJobLabel=regexp.MustCompile(`^ci-fleet-p00-job-[0-9a-f]{24}$`)

func knownJobConclusion(s string)bool{
 switch s{
 case "success","failure","cancelled","timed_out":return true
 default:return false
 }
}

// JobTerminalRead proves a narrow first-attempt terminal REST observation,
// not process exit, a launch fence, or permission to remove resources.
// REST numeric job ID is not assumed equal to the SDK's request ID or JobID.
type JobTerminalRead struct{
 Run JobRunRead
 RESTJobID int64
 RunnerID int
 RunnerName,Label,Conclusion string
 ObservedAt time.Time
}

func ReadSandboxJobTerminal(ctx context.Context,token string,runID int64,sha,label string,runnerID int)(JobTerminalRead,error){
 return readSandboxJobTerminal(ctx,jobReadClient(),"https://api.github.com",token,runID,sha,label,runnerID)
}
func readSandboxJobTerminal(ctx context.Context,c *http.Client,base,token string,runID int64,sha,label string,runnerID int)(JobTerminalRead,error){
 deny:=errors.New("terminal job identity or status unverified; retain resources")
 var e JobTerminalRead
 if runID<=0 || !immutableSHA.MatchString(sha) || !terminalJobLabel.MatchString(label) || runnerID<=0{return e,deny}
 run,err:=readSandboxJobRunState(ctx,c,base,token,runID,sha,true)
 if err!=nil{return e,deny}
 var list struct{
  Total *int `json:"total_count"`
  Jobs []struct{
   ID int64 `json:"id"`
   RunID int64 `json:"run_id"`
   HeadSHA string `json:"head_sha"`
   Name string `json:"name"`
   Status string `json:"status"`
   Conclusion string `json:"conclusion"`
   Started time.Time `json:"started_at"`
   Completed time.Time `json:"completed_at"`
   Labels []string `json:"labels"`
   RunnerID int `json:"runner_id"`
   RunnerName string `json:"runner_name"`
   RunnerGroupID int `json:"runner_group_id"`
  } `json:"jobs"`
 }
 endpoint:="/repos/"+AppSandboxName+"/actions/runs/"+strconv.FormatInt(runID,10)+"/attempts/1/jobs?per_page=2"
 if sandboxGET(ctx,c,base,token,endpoint,&list)!=nil || list.Total==nil || *list.Total!=1 || len(list.Jobs)!=1{return e,deny}
 j:=list.Jobs[0]
 now:=time.Now()
 name:="fleet-p00-jit-"+strings.TrimPrefix(label,"ci-fleet-p00-job-")
 if j.ID<=0 || j.RunID!=runID || j.HeadSHA!=sha || j.Name!="native" ||
  j.Status!="completed" || !knownJobConclusion(j.Conclusion) || j.Conclusion!=run.Conclusion ||
  j.RunnerID!=runnerID || j.RunnerName!=name || j.RunnerGroupID!=1 ||
  len(j.Labels)!=1 || j.Labels[0]!=label || j.Started.IsZero() || j.Completed.IsZero() ||
  j.Completed.Before(j.Started) || j.Completed.After(now){return e,deny}
 // Recheck the current attempt and immutable workflow after listing jobs,
 // so a rerun or scope change observed during these reads cannot qualify.
 latest,err:=readSandboxJobRunState(ctx,c,base,token,runID,sha,true)
 if err!=nil || latest.Conclusion!=run.Conclusion || string(latest.Workflow)!=string(run.Workflow){return e,deny}
 return JobTerminalRead{Run:latest,RESTJobID:j.ID,RunnerID:runnerID,RunnerName:name,Label:label,Conclusion:j.Conclusion,ObservedAt:time.Now()},nil
}
