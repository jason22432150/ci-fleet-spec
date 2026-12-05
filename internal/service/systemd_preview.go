package service

import (
	"bytes"
	"errors"
	"fmt"
)

var ErrSystemdPreview = errors.New("offline systemd preview unavailable")

// SystemdPreviewReview describes exact inert fixture bytes, not a loaded
// unit or a production configuration. All authority flags remain false.
type SystemdPreviewReview struct {
	PreviewConsistent bool
	HostVerified bool
	InstallAllowed bool
	StartAllowed bool
	AdmissionAllowed bool
}

// systemdPreview is intentionally not an installable service configuration.
// It has no Install section, uses an always-false root-path condition on
// normal Linux, refuses manual start, and points only to /usr/bin/false.
// These properties do not constrain arbitrary edits or external drop-ins.
func systemdPreview(role Role)(string,[]byte){
	var account string
	switch role{
	case ControllerRole:account="cifleetctl"
	case AgentRole:account="cifleetagent"
	default:return "",nil
	}
	unit:="cifleet-preview-"+string(role)+".service"
	raw:=fmt.Sprintf(`# CI Fleet inert offline preview; never install.
[Unit]
Description=CI Fleet offline %s preview
RefuseManualStart=yes
ConditionPathExists=!/

[Service]
Type=oneshot
User=%s
Group=%s
ExecStart=/usr/bin/false
Restart=no
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
PrivateTmp=yes
PrivateDevices=yes
PrivateNetwork=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_UNIX
`,role,account,account)
	return unit,[]byte(raw)
}

// ReviewSystemdPreview accepts exactly the role-specific name and bytes.
// It neither parses untrusted directives nor reads from or writes to disk.
func ReviewSystemdPreview(role Role,unit string,raw []byte)(SystemdPreviewReview,error){
	name,expected:=systemdPreview(role)
	if name==""||unit!=name||len(raw)!=len(expected)||!bytes.Equal(raw,expected){
		return SystemdPreviewReview{},ErrSystemdPreview
	}
	return SystemdPreviewReview{PreviewConsistent:true},nil
}
