package service

import (
	"strings"
	"testing"
)

func syntheticWindowsProtectedPaths(role Role, pin string) []WindowsProtectedPathEvidence {
	var records []WindowsProtectedPathEvidence
	for _, rule := range windowsProtectedPathRules(role) {
		e := WindowsProtectedPathEvidence{
			Path: rule.path, Kind: rule.kind, OwnerSID: "S-1-5-18", Links: 1,
			LocalNTFSObserved: true, StableObservation: true, NoReparseTraversal: true,
			NoAlternateDataStreams: true, CanonicalPathObserved: true,
			ACLReviewComplete: true, NonNullDACLObserved: true,
			NoUntrustedMutation: true, NoServiceSecurityMutation: true,
			RoleAccessConsistent: true, PeerPrivateAccessDenied: rule.private,
		}
		if rule.kind == PathRegular {
			e.Size, e.SHA256 = 4096, pin
		}
		records = append(records, e)
	}
	return records
}

func TestWindowsProtectedPaths(t *testing.T) {
	pin := strings.Repeat("a", 64)
	for _, role := range []Role{ControllerRole, AgentRole} {
		t.Run(string(role), func(t *testing.T) {
			records := syntheticWindowsProtectedPaths(role, pin)
			if out, err := ReviewWindowsProtectedPaths(role, pin, records); err != nil || out != (ProtectedPathReview{LayoutConsistent: true}) {
				t.Fatal("valid assertions rejected", out, err)
			}
			for _, tc := range []struct {
				name string
				edit func([]WindowsProtectedPathEvidence) []WindowsProtectedPathEvidence
			}{
				{"missing", func(e []WindowsProtectedPathEvidence) []WindowsProtectedPathEvidence { return e[:len(e)-1] }},
				{"extra", func(e []WindowsProtectedPathEvidence) []WindowsProtectedPathEvidence { return append(e,e[0]) }},
				{"duplicate", func(e []WindowsProtectedPathEvidence) []WindowsProtectedPathEvidence { e[1]=e[0];return e }},
				{"case alias", func(e []WindowsProtectedPathEvidence) []WindowsProtectedPathEvidence { e[1].Path=strings.ToLower(e[1].Path);return e }},
				{"UNC", func(e []WindowsProtectedPathEvidence) []WindowsProtectedPathEvidence { e[0].Path="\\\\server\\share";return e }},
				{"wrong kind", func(e []WindowsProtectedPathEvidence) []WindowsProtectedPathEvidence { e[6].Kind=PathDirectory;return e }},
				{"service owner", func(e []WindowsProtectedPathEvidence) []WindowsProtectedPathEvidence { e[10].OwnerSID=proposedWindowsSID(role);return e }},
				{"unknown owner", func(e []WindowsProtectedPathEvidence) []WindowsProtectedPathEvidence { e[0].OwnerSID="S-1-1-0";return e }},
				{"zero links", func(e []WindowsProtectedPathEvidence) []WindowsProtectedPathEvidence { e[6].Links=0;return e }},
				{"hard link", func(e []WindowsProtectedPathEvidence) []WindowsProtectedPathEvidence { e[6].Links=2;return e }},
				{"small binary", func(e []WindowsProtectedPathEvidence) []WindowsProtectedPathEvidence { e[6].Size=255;return e }},
				{"large binary", func(e []WindowsProtectedPathEvidence) []WindowsProtectedPathEvidence { e[6].Size=(256<<20)+1;return e }},
				{"digest mismatch", func(e []WindowsProtectedPathEvidence) []WindowsProtectedPathEvidence { e[6].SHA256=strings.Repeat("b",64);return e }},
				{"directory digest", func(e []WindowsProtectedPathEvidence) []WindowsProtectedPathEvidence { e[0].SHA256=pin;return e }},
				{"remote or non NTFS", func(e []WindowsProtectedPathEvidence) []WindowsProtectedPathEvidence { e[0].LocalNTFSObserved=false;return e }},
				{"unstable", func(e []WindowsProtectedPathEvidence) []WindowsProtectedPathEvidence { e[6].StableObservation=false;return e }},
				{"reparse", func(e []WindowsProtectedPathEvidence) []WindowsProtectedPathEvidence { e[1].NoReparseTraversal=false;return e }},
				{"alternate stream", func(e []WindowsProtectedPathEvidence) []WindowsProtectedPathEvidence { e[6].NoAlternateDataStreams=false;return e }},
				{"canonical unknown", func(e []WindowsProtectedPathEvidence) []WindowsProtectedPathEvidence { e[6].CanonicalPathObserved=false;return e }},
				{"ACL partial", func(e []WindowsProtectedPathEvidence) []WindowsProtectedPathEvidence { e[7].ACLReviewComplete=false;return e }},
				{"null DACL", func(e []WindowsProtectedPathEvidence) []WindowsProtectedPathEvidence { e[6].NonNullDACLObserved=false;return e }},
				{"untrusted mutation", func(e []WindowsProtectedPathEvidence) []WindowsProtectedPathEvidence { e[7].NoUntrustedMutation=false;return e }},
				{"security mutation", func(e []WindowsProtectedPathEvidence) []WindowsProtectedPathEvidence { e[10].NoServiceSecurityMutation=false;return e }},
				{"role access", func(e []WindowsProtectedPathEvidence) []WindowsProtectedPathEvidence { e[6].RoleAccessConsistent=false;return e }},
				{"peer access", func(e []WindowsProtectedPathEvidence) []WindowsProtectedPathEvidence { e[10].PeerPrivateAccessDenied=false;return e }},
			} {
				t.Run(tc.name, func(t *testing.T) {
					bad := tc.edit(syntheticWindowsProtectedPaths(role,pin))
					if out, err := ReviewWindowsProtectedPaths(role,pin,bad); err != ErrProtectedPathReview || out != (ProtectedPathReview{}) {
						t.Fatal("unsafe assertion accepted")
					}
				})
			}
			for _, badPin := range []string{"",strings.Repeat("0",64),strings.Repeat("A",64)} {
				if _, err := ReviewWindowsProtectedPaths(role,badPin,records); err != ErrProtectedPathReview { t.Fatal("invalid pin accepted") }
			}
		})
	}
	if _, err := ReviewWindowsProtectedPaths(RunnerRole,pin,nil); err != ErrProtectedPathReview { t.Fatal("runner accepted") }
}
