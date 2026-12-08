package service

import (
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
)

var ErrWindowsServiceIdentity = errors.New("offline Windows service identity review unavailable")
var ErrWindowsSCMVacancy = errors.New("offline Windows SCM vacancy review unavailable")

// Production candidate names are separate from the inert preview names.
func proposedWindowsService(role Role) (string, string) {
	switch role {
	case ControllerRole:
		return "CIFleetServiceV1Controller", "CI Fleet Controller v1"
	case AgentRole:
		return "CIFleetServiceV1Agent", "CI Fleet Agent v1"
	default:
		return "", ""
	}
}

// Service SID derivation is a Windows identifier convention, not a
// cryptographic security mechanism or proof of an existing account.
// Input is restricted to the two fixed ASCII service names.
func proposedWindowsSID(role Role) string {
	name, _ := proposedWindowsService(role)
	if name == "" {
		return ""
	}
	words := utf16.Encode([]rune(strings.ToUpper(name)))
	raw := make([]byte, len(words)*2)
	for i, word := range words {
		binary.LittleEndian.PutUint16(raw[i*2:], word)
	}
	sum := sha1.Sum(raw)
	return fmt.Sprintf("S-1-5-80-%d-%d-%d-%d-%d",
		binary.LittleEndian.Uint32(sum[0:4]),
		binary.LittleEndian.Uint32(sum[4:8]),
		binary.LittleEndian.Uint32(sum[8:12]),
		binary.LittleEndian.Uint32(sum[12:16]),
		binary.LittleEndian.Uint32(sum[16:20]))
}

// These are asserted future token/account properties, not authenticated
// observations. Virtual accounts are not pre-created local user accounts.
type WindowsServiceIdentityEvidence struct {
	Role                         Role
	ServiceName                  string
	AccountName                  string
	ServiceSID                   string
	TokenUserSID                 string
	VirtualAccountObserved       bool
	NameMappingComplete          bool
	TokenReviewComplete          bool
	PrivilegeReviewComplete      bool
	NoAdministrativeAccess       bool
	NoInteractiveLogon           bool
	NoPeerResourceAccess         bool
	RestrictedServiceSIDObserved bool
}

func ReviewWindowsServiceIdentities(records []WindowsServiceIdentityEvidence) (IdentityReview, error) {
	deny := func() (IdentityReview, error) { return IdentityReview{}, ErrWindowsServiceIdentity }
	if len(records) != 2 {
		return deny()
	}
	seen := make(map[Role]bool, 2)
	sids := make(map[string]bool, 2)
	for _, e := range records {
		name, _ := proposedWindowsService(e.Role)
		sid := proposedWindowsSID(e.Role)
		if name == "" || seen[e.Role] || sids[sid] ||
			e.ServiceName != name || e.AccountName != `NT SERVICE\`+name ||
			e.ServiceSID != sid || e.TokenUserSID != sid ||
			!e.VirtualAccountObserved || !e.NameMappingComplete ||
			!e.TokenReviewComplete || !e.PrivilegeReviewComplete ||
			!e.NoAdministrativeAccess || !e.NoInteractiveLogon ||
			!e.NoPeerResourceAccess || !e.RestrictedServiceSIDObserved {
			return deny()
		}
		seen[e.Role], sids[sid] = true, true
	}
	return IdentityReview{SeparationConsistent: true}, nil
}

// Identity and vacancy are separate phases: a future token review cannot
// be evidence that the same service is currently absent.
type WindowsSCMRoleVacancyEvidence struct {
	Role                       Role
	ServiceName                string
	DisplayName                string
	NameAbsentObserved         bool
	DisplayNameAbsentObserved  bool
	RegistryKeyAbsentObserved  bool
	NoPendingDeletionObserved  bool
	NoAssociatedProcessObserved bool
	NoIncomingDependencyObserved bool
}

type WindowsSCMVacancyEvidence struct {
	LocalManagerObserved       bool
	EnumerationComplete        bool
	CaseInsensitiveReviewComplete bool
	ActiveRegistryViewReviewed bool
	StableObservation          bool
	Roles                      []WindowsSCMRoleVacancyEvidence
}

type WindowsSCMVacancyReview struct {
	VacancyConsistent bool
	HostVerified      bool
	InstallAllowed    bool
	RegisterAllowed   bool
	StartAllowed      bool
	AdmissionAllowed  bool
}

func ReviewWindowsSCMVacancy(e WindowsSCMVacancyEvidence) (WindowsSCMVacancyReview, error) {
	deny := func() (WindowsSCMVacancyReview, error) { return WindowsSCMVacancyReview{}, ErrWindowsSCMVacancy }
	if !e.LocalManagerObserved || !e.EnumerationComplete ||
		!e.CaseInsensitiveReviewComplete || !e.ActiveRegistryViewReviewed ||
		!e.StableObservation || len(e.Roles) != 2 {
		return deny()
	}
	seen := make(map[Role]bool, 2)
	for _, record := range e.Roles {
		name, display := proposedWindowsService(record.Role)
		if name == "" || seen[record.Role] || record.ServiceName != name ||
			record.DisplayName != display || !record.NameAbsentObserved ||
			!record.DisplayNameAbsentObserved || !record.RegistryKeyAbsentObserved ||
			!record.NoPendingDeletionObserved || !record.NoAssociatedProcessObserved ||
			!record.NoIncomingDependencyObserved {
			return deny()
		}
		seen[record.Role] = true
	}
	return WindowsSCMVacancyReview{VacancyConsistent: true}, nil
}
