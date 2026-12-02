package poc

import (
 "context"
 "errors"
 "net/http"
 "strings"
)

// ReadSandboxDispatchPreflight uses GET only, no redirects and fixed GitHub
// endpoints. Both tokens must be limited to the exact sandbox repository.
// Token permissions themselves must be verified at installation-token issue;
// successful reads alone do not prove Actions write or least privilege.
// The caller must compare returned bytes to the embedded reviewed workflow.
func ReadSandboxDispatchPreflight(ctx context.Context,writeToken,readToken,sha string)([]byte,error){
 return readSandboxDispatchPreflight(ctx,jobReadClient(),"https://api.github.com",writeToken,readToken,sha)
}

type dispatchWorkflowMetadata struct{
 ID int64
 Path string
 State string
}
func readSandboxDispatchPreflight(ctx context.Context,c *http.Client,base,writeToken,readToken,sha string)([]byte,error){
 deny:=errors.New("sandbox dispatch preflight failed")
 if ctx.Err()!=nil || c==nil || strings.TrimSpace(writeToken)=="" ||
  strings.TrimSpace(readToken)=="" || writeToken==readToken || !immutableSHA.MatchString(sha){return nil,deny}
 prefix:="/repos/"+AppSandboxName
 // Check both installation tokens, not just the reader. The shared scope
 // check pins the repository numeric ID for this specific sandbox.
 for _,token:=range []string{writeToken,readToken}{
  if _,err:=checkSandbox(ctx,c,base,AppSandboxName,token);err!=nil{return nil,deny}
 }
 mainMatches:=func()bool{
  var head struct{
   Ref string
   Object struct{Type,SHA string}
  }
  return sandboxGET(ctx,c,base,readToken,prefix+"/git/ref/heads/main",&head)==nil &&
   head.Ref=="refs/heads/main" && head.Object.Type=="commit" && head.Object.SHA==sha
 }
 if !mainMatches(){return nil,deny}
 var workflowID int64
 for _,token:=range []string{writeToken,readToken}{
  var w dispatchWorkflowMetadata
  if sandboxGET(ctx,c,base,token,prefix+"/actions/workflows/p00-job.yml",&w)!=nil ||
   w.ID<=0 || w.Path!=jobWorkflowPath || w.State!="active" ||
   (workflowID!=0 && workflowID!=w.ID){return nil,deny}
  workflowID=w.ID
 }
 raw,err:=readJobContent(ctx,c,base,readToken,jobWorkflowPath,sha)
 if err!=nil || !mainMatches() || ctx.Err()!=nil{return nil,deny}
 // A race remains after this final GET. The dispatch receipt's actual run
 // must be read and match the reviewed SHA before any acquisition.
 return raw,nil
}
