package routing

import "testing"

func TestEvaluate(t *testing.T){
 mac:=Platform{"macos","arm64"}
 linux:=Platform{"linux","amd64"}
 windows:=Platform{"windows","amd64"}
 base:=Request{Platform:mac,OriginalLabel:"macos-15",Policies:Policies{
  Global:PlatformPolicy{mac:LocalOnly,linux:CloudOnly,windows:CloudOnly},
 },Evidence:Evidence{
  HostedLabelVerified:true,MigrationApproved:true,PrivateRepository:true,
  RepositoryAuthorized:true,ExplicitlyTrusted:true,TrustedCommitVerified:true,
  CompatibleProfileVerified:true,ProviderReady:true,
 }}
 for _,tc:=range []struct{
  name string
  edit func(*Request)
  mode Mode
  source Source
  disposition Disposition
  reason string
 }{
  {"mac local candidate",nil,LocalOnly,Global,LocalReviewCandidate,"local_review_only"},
  {"linux hosted",func(r *Request){r.Platform=linux;r.OriginalLabel="ubuntu-latest"},CloudOnly,Global,KeepHosted,"explicit_cloud_only"},
  {"windows hosted",func(r *Request){r.Platform=windows;r.OriginalLabel="windows-latest"},CloudOnly,Global,KeepHosted,"explicit_cloud_only"},
  {"default unchanged",func(r *Request){r.Policies=Policies{}},Unset,Default,Preserve,"no_policy"},
  {"architecture not implicitly mapped",func(r *Request){r.Platform=Platform{"macos","amd64"}},Unset,Default,Preserve,"no_policy"},
  {"repository overrides",func(r *Request){r.Policies.Repository=PlatformPolicy{mac:CloudOnly}},CloudOnly,Repository,KeepHosted,"explicit_cloud_only"},
  {"workflow overrides",func(r *Request){r.Policies.Repository=PlatformPolicy{mac:CloudOnly};r.Policies.Workflow=PlatformPolicy{mac:LocalOnly}},LocalOnly,Workflow,LocalReviewCandidate,"local_review_only"},
  {"job overrides",func(r *Request){r.Policies.Workflow=PlatformPolicy{mac:LocalOnly};r.Policies.Job=PlatformPolicy{mac:CloudOnly}},CloudOnly,Job,KeepHosted,"explicit_cloud_only"},
  {"unset inherits",func(r *Request){r.Policies.Job=PlatformPolicy{mac:Unset}},LocalOnly,Global,LocalReviewCandidate,"local_review_only"},
  {"other platform override ignored",func(r *Request){r.Policies.Job=PlatformPolicy{linux:LocalOnly}},LocalOnly,Global,LocalReviewCandidate,"local_review_only"},
  {"disable overrides local",func(r *Request){r.Policies.Job=PlatformPolicy{mac:LocalOnly};r.Evidence.LocalDisabled=true},LocalOnly,Job,Blocked,"local_disabled"},
  {"public blocked",func(r *Request){r.Evidence.PrivateRepository=false},LocalOnly,Global,Blocked,"repository_not_private_nonfork"},
  {"private fork blocked",func(r *Request){r.Evidence.Fork=true},LocalOnly,Global,Blocked,"repository_not_private_nonfork"},
  {"unauthorized blocked",func(r *Request){r.Evidence.RepositoryAuthorized=false},LocalOnly,Global,Blocked,"repository_not_trusted"},
  {"trust missing",func(r *Request){r.Evidence.ExplicitlyTrusted=false},LocalOnly,Global,Blocked,"repository_not_trusted"},
  {"commit unknown",func(r *Request){r.Evidence.TrustedCommitVerified=false},LocalOnly,Global,Blocked,"commit_unverified"},
  {"migration not approved",func(r *Request){r.Evidence.MigrationApproved=false},LocalOnly,Global,Blocked,"migration_not_approved"},
  {"profile mismatch",func(r *Request){r.Evidence.CompatibleProfileVerified=false},LocalOnly,Global,Blocked,"profile_unverified"},
  {"offline no cloud fallback",func(r *Request){r.Evidence.ProviderReady=false},LocalOnly,Global,Blocked,"provider_unready"},
  {"cloud not affected by local readiness",func(r *Request){r.Policies.Job=PlatformPolicy{mac:CloudOnly};r.Evidence=Evidence{HostedLabelVerified:true,LocalDisabled:true}},CloudOnly,Job,KeepHosted,"explicit_cloud_only"},
  {"unverified label",func(r *Request){r.Evidence.HostedLabelVerified=false},LocalOnly,Global,ReviewRequired,"hosted_label_unverified"},
  {"expression",func(r *Request){r.OriginalLabel="${{ matrix.os }}"},LocalOnly,Global,ReviewRequired,"hosted_label_unverified"},
  {"multiple labels",func(r *Request){r.OriginalLabel="[self-hosted, macOS]"},LocalOnly,Global,ReviewRequired,"hosted_label_unverified"},
  {"unknown cloud label",func(r *Request){r.Policies.Job=PlatformPolicy{mac:CloudOnly};r.Evidence.HostedLabelVerified=false},CloudOnly,Job,ReviewRequired,"hosted_label_unverified"},
  {"invalid mode no inheritance",func(r *Request){r.Policies.Job=PlatformPolicy{mac:Mode("cloud_preferred")}},Mode("cloud_preferred"),Job,ReviewRequired,"invalid_policy"},
  {"unknown architecture",func(r *Request){r.Platform.Arch="unknown"},Unset,Default,ReviewRequired,"unknown_platform"},
 }{
  t.Run(tc.name,func(t *testing.T){
   r:=base
   if tc.edit!=nil{tc.edit(&r)}
   d:=Evaluate(r)
   if d.Mode!=tc.mode||d.Source!=tc.source||d.Disposition!=tc.disposition||d.Reason!=tc.reason||d.OriginalLabel!=r.OriginalLabel{
    t.Fatalf("unexpected decision: %+v",d)
   }
  })
 }
}
