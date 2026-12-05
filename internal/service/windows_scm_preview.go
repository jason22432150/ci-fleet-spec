package service

import (
	"errors"
	"reflect"
)

var ErrWindowsSCMPreview = errors.New("offline Windows SCM preview unavailable")

// WindowsSCMPreviewEntry is an asserted, incomplete, non-installable service
// configuration outline. It is never passed to the Windows SCM.
type WindowsSCMPreviewEntry struct {
	Role             Role
	ServiceName      string
	DisplayName      string
	ServiceType      uint32
	StartType        uint32
	ErrorControl     uint32
	BinaryPath       string
	AccountName      string
	Dependencies     []string
	Interactive      bool
	DelayedAutoStart bool
	FailureRestart   bool
}

type WindowsSCMPreviewReview struct {
	PreviewConsistent bool
	SCMStateKnown     bool
	IdentityVerified  bool
	InstallAllowed    bool
	RegisterAllowed   bool
	StartAllowed      bool
	AdmissionAllowed  bool
}

// windowsSCMPreview returns a deliberately incomplete, disabled proposal.
// The numeric constants correspond to WIN32_OWN_PROCESS, DISABLED, and
// ERROR_NORMAL; neither an executable nor a service account is specified.
// Never interpret this as an argument list for CreateService.
func windowsSCMPreview(role Role) (WindowsSCMPreviewEntry, bool) {
	var name, display string
	switch role {
	case ControllerRole:
		name = "CIFleetPreviewController"
		display = "CI Fleet offline Controller preview"
	case AgentRole:
		name = "CIFleetPreviewAgent"
		display = "CI Fleet offline Agent preview"
	default:
		return WindowsSCMPreviewEntry{}, false
	}
	return WindowsSCMPreviewEntry{
		Role: role, ServiceName: name, DisplayName: display,
		ServiceType: 0x10, StartType: 0x4, ErrorControl: 0x1,
	}, true
}

// ReviewWindowsSCMPreviews accepts precisely two role-specific inert
// proposals. It performs no SCM, registry, filesystem, identity, or ACL
// lookup, and grants no authority even when the comparison succeeds.
func ReviewWindowsSCMPreviews(records []WindowsSCMPreviewEntry) (WindowsSCMPreviewReview, error) {
	deny := func() (WindowsSCMPreviewReview, error) {
		return WindowsSCMPreviewReview{}, ErrWindowsSCMPreview
	}
	if len(records) != 2 {
		return deny()
	}
	seen := make(map[Role]bool, 2)
	for _, record := range records {
		expected, ok := windowsSCMPreview(record.Role)
		if !ok || seen[record.Role] || !reflect.DeepEqual(record, expected) {
			return deny()
		}
		seen[record.Role] = true
	}
	if !seen[ControllerRole] || !seen[AgentRole] {
		return deny()
	}
	return WindowsSCMPreviewReview{PreviewConsistent: true}, nil
}
