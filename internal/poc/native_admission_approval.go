package poc

import "time"

const NativeAdmissionApprovalProtocol="native-admission-approval-v1"
const NativeAdmissionApprovalLifetime=10*time.Minute

// An operator reviews this exact single-job plan before token issuance.
// IDs assigned by GitHub are deliberately absent at this stage. This
// value is not authentication by itself: the future root entry point
// must obtain it from an explicitly approved protected operator input.
type NativeAdmissionApproval struct {
 Protocol string `json:"protocol"`
 RepositoryID int64 `json:"repository_id"`
 Label string `json:"label"`
 Commit string `json:"commit"`
 Stage string `json:"stage"`
 ListenerSHA string `json:"listener_sha256"`
 SupervisorSHA string `json:"supervisor_sha256"`
 RunnerUID uint32 `json:"runner_uid"`
 RunnerGID uint32 `json:"runner_gid"`
 IssuedUnix int64 `json:"issued_unix"`
 ExpiresUnix int64 `json:"expires_unix"`
}

func(a NativeAdmissionApproval)ValidAt(now time.Time)bool{
 return !now.IsZero() && a.Protocol==NativeAdmissionApprovalProtocol &&
  a.RepositoryID==appSandboxID && nativeBindingLabel.MatchString(a.Label) &&
  immutableSHA.MatchString(a.Commit) && nativeBindingStage.MatchString(a.Stage) &&
  nativeBindingDigest.MatchString(a.ListenerSHA) && nativeBindingDigest.MatchString(a.SupervisorSHA) &&
  a.RunnerUID>0 && a.RunnerUID<1<<31 && a.RunnerGID>0 && a.RunnerGID!=80 && a.RunnerGID<1<<31 &&
  a.IssuedUnix>0 && a.ExpiresUnix>a.IssuedUnix &&
  a.ExpiresUnix-a.IssuedUnix<=int64(NativeAdmissionApprovalLifetime/time.Second) &&
  a.IssuedUnix<=now.Unix() && now.Unix()<a.ExpiresUnix
}
