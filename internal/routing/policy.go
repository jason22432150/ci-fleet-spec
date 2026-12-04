// Package routing evaluates an offline migration policy. It never edits
// workflows, dispatches jobs, provisions runners or authorizes execution.
package routing

// Platform describes the original hosted job's verified native OS/arch.
// It is not a label parser or a current GitHub support matrix.
type Platform struct {
 OS string
 Arch string
}

func (p Platform) valid() bool {
 return (p.OS=="macos"||p.OS=="linux"||p.OS=="windows") &&
  (p.Arch=="amd64"||p.Arch=="arm64")
}

type Mode string
const (
 Unset Mode = ""
 LocalOnly Mode = "local_only"
 CloudOnly Mode = "cloud_only"
)

type PlatformPolicy map[Platform]Mode
type Policies struct {
 Global, Repository, Workflow, Job PlatformPolicy
}

type Source string
const (
 Default Source = "default"
 Global Source = "global"
 Repository Source = "repository"
 Workflow Source = "workflow"
 Job Source = "job"
)

// Evidence is provided by a future independently verified inventory and
// workflow review. This package does not establish any of these facts.
type Evidence struct {
 HostedLabelVerified bool
 MigrationApproved bool
 PrivateRepository bool
 RepositoryAuthorized bool
 ExplicitlyTrusted bool
 TrustedCommitVerified bool
 Fork bool
 LocalDisabled bool
 CompatibleProfileVerified bool
 ProviderReady bool
}

type Request struct {
 Platform Platform
 OriginalLabel string
 Policies Policies
 Evidence Evidence
}

type Disposition string
const (
 Preserve Disposition = "preserve"
 KeepHosted Disposition = "keep_hosted"
 LocalReviewCandidate Disposition = "local_review_candidate"
 ReviewRequired Disposition = "review_required"
 Blocked Disposition = "blocked"
)

// Decision is planning evidence only. The original label is preserved
// verbatim; no local label is generated and no fallback is authorized.
type Decision struct {
 Mode Mode
 Source Source
 Disposition Disposition
 OriginalLabel string
 Reason string
}

func literalLabel(s string) bool {
 if len(s)==0||len(s)>128{return false}
 for _,c:=range s{
  if !(c>='a'&&c<='z'||c>='A'&&c<='Z'||c>='0'&&c<='9'||c=='-'||c=='_'||c=='.'){return false}
 }
 return true
}

// Evaluate applies safety restrictions before returning any local review
// candidate. A local-only failure is never converted to cloud. An unset
// policy preserves the existing workflow, without asserting it is safe.
// A verified hosted literal is an input prerequisite, not inferred from
// strings such as "macos-latest". Unknown YAML forms require review.
func Evaluate(r Request) Decision {
 d:=Decision{Mode:Unset,Source:Default,Disposition:Preserve,OriginalLabel:r.OriginalLabel,Reason:"no_policy"}
 if !r.Platform.valid(){
  d.Disposition=ReviewRequired;d.Reason="unknown_platform";return d
 }
 for _,layer:=range []struct{source Source;policy PlatformPolicy}{
  {Job,r.Policies.Job},{Workflow,r.Policies.Workflow},
  {Repository,r.Policies.Repository},{Global,r.Policies.Global},
 }{
  mode:=layer.policy[r.Platform]
  if mode==Unset{continue}
  d.Mode,d.Source=mode,layer.source
  if mode!=LocalOnly&&mode!=CloudOnly{d.Disposition=ReviewRequired;d.Reason="invalid_policy";return d}
  break
 }
 if d.Mode==Unset{return d}
 if !literalLabel(r.OriginalLabel)||!r.Evidence.HostedLabelVerified{
  d.Disposition=ReviewRequired;d.Reason="hosted_label_unverified";return d
 }
 if d.Mode==CloudOnly{
  d.Disposition=KeepHosted;d.Reason="explicit_cloud_only";return d
 }
 d.Disposition=Blocked
 e:=r.Evidence
 switch{
 case e.LocalDisabled:d.Reason="local_disabled"
 case !e.PrivateRepository||e.Fork:d.Reason="repository_not_private_nonfork"
 case !e.RepositoryAuthorized||!e.ExplicitlyTrusted:d.Reason="repository_not_trusted"
 case !e.TrustedCommitVerified:d.Reason="commit_unverified"
 case !e.MigrationApproved:d.Reason="migration_not_approved"
 case !e.CompatibleProfileVerified:d.Reason="profile_unverified"
 case !e.ProviderReady:d.Reason="provider_unready"
 default:d.Disposition=LocalReviewCandidate;d.Reason="local_review_only"
 }
 return d
}
