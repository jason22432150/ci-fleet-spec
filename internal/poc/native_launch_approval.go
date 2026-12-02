package poc

import "time"

const NativeLaunchApprovalProtocol="native-launch-approval-v1"
const NativeLaunchApprovalLifetime=5*time.Minute

// Nonsecret exact-job approval. A matching value is NOT authority by itself:
// it must be read from a protected operator-owned file and consumed once
// by the isolated supervisor before starting the child.
type NativeLaunchApproval struct {
 Protocol string `json:"protocol"`
 Binding NativeJobBinding `json:"binding"`
 SupervisorSHA string `json:"supervisor_sha256"`
 RunnerUID uint32 `json:"runner_uid"`
 RunnerGID uint32 `json:"runner_gid"`
 IssuedUnix int64 `json:"issued_unix"`
 ExpiresUnix int64 `json:"expires_unix"`
}

func(a NativeLaunchApproval)Matches(b NativeJobBinding,digest string,uid,gid uint32,now time.Time)bool{
 if now.IsZero() || !b.Valid() || a.Protocol!=NativeLaunchApprovalProtocol ||
  a.Binding!=b || !nativeBindingDigest.MatchString(digest) || a.SupervisorSHA!=digest ||
  uid==0 || uid>=1<<31 || gid==0 || gid==80 || gid>=1<<31 ||
  a.RunnerUID!=uid || a.RunnerGID!=gid ||
  a.IssuedUnix<=0 || a.ExpiresUnix<=a.IssuedUnix ||
  a.ExpiresUnix-a.IssuedUnix>int64(NativeLaunchApprovalLifetime/time.Second){return false}
 return a.IssuedUnix<=now.Unix() && now.Unix()<a.ExpiresUnix
}
