package service

// Fixed candidate C: NTFS layout, not paths to open or create.
const ProposedWindowsServiceBase = "C:\\Program Files\\CI-Fleet\\service-v1"
const ProposedWindowsStateBase = "C:\\ProgramData\\CI-Fleet\\service-v1"

// All fields are assertions, not native security descriptors or access checks.
type WindowsProtectedPathEvidence struct {
	Path string
	Kind PathKind
	OwnerSID string
	Links uint64
	Size int64
	SHA256 string
	LocalNTFSObserved bool
	StableObservation bool
	NoReparseTraversal bool
	NoAlternateDataStreams bool
	CanonicalPathObserved bool
	ACLReviewComplete bool
	NonNullDACLObserved bool
	NoUntrustedMutation bool
	NoServiceSecurityMutation bool
	RoleAccessConsistent bool
	PeerPrivateAccessDenied bool
}

type windowsPathRule struct {
	path string
	kind PathKind
	private bool
}

func windowsProtectedPathRules(role Role) []windowsPathRule {
	if role != ControllerRole && role != AgentRole {
		return nil
	}
	root := ProposedWindowsServiceBase + "\\" + string(role)
	state := ProposedWindowsStateBase + "\\" + string(role)
	return []windowsPathRule{
		{"C:\\", PathDirectory, false},
		{"C:\\Program Files", PathDirectory, false},
		{"C:\\Program Files\\CI-Fleet", PathDirectory, false},
		{ProposedWindowsServiceBase, PathDirectory, false},
		{root, PathDirectory, true},
		{root + "\\bin", PathDirectory, true},
		{root + "\\bin\\cifleet-" + string(role) + ".exe", PathRegular, true},
		{"C:\\ProgramData", PathDirectory, false},
		{"C:\\ProgramData\\CI-Fleet", PathDirectory, false},
		{ProposedWindowsStateBase, PathDirectory, false},
		{state, PathDirectory, true},
	}
}

// Trusted ownership does not imply safe ACLs. Service identities must
// not own these paths or have WRITE_DAC/WRITE_OWNER access.
func windowsTrustedOwner(s string) bool {
	return s == "S-1-5-18" || s == "S-1-5-32-544" ||
		s == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
}

// ReviewWindowsProtectedPaths checks asserted exact coverage only.
// No signature verification, descriptor parsing, path resolution or OS IO.
func ReviewWindowsProtectedPaths(role Role, expectedDigest string, records []WindowsProtectedPathEvidence) (ProtectedPathReview, error) {
	deny := func() (ProtectedPathReview, error) { return ProtectedPathReview{}, ErrProtectedPathReview }
	rules := windowsProtectedPathRules(role)
	if len(rules) == 0 || !validServiceDigest(expectedDigest) || len(records) != len(rules) {
		return deny()
	}
	byPath := make(map[string]WindowsProtectedPathEvidence, len(rules))
	for _, e := range records {
		if _, exists := byPath[e.Path]; exists {
			return deny()
		}
		byPath[e.Path] = e
	}
	for _, rule := range rules {
		e, ok := byPath[rule.path]
		if !ok || e.Kind != rule.kind || !windowsTrustedOwner(e.OwnerSID) ||
			e.Links == 0 || e.Size < 0 || !e.LocalNTFSObserved ||
			!e.StableObservation || !e.NoReparseTraversal ||
			!e.NoAlternateDataStreams || !e.CanonicalPathObserved ||
			!e.ACLReviewComplete || !e.NonNullDACLObserved ||
			!e.NoUntrustedMutation || !e.NoServiceSecurityMutation ||
			!e.RoleAccessConsistent || (rule.private && !e.PeerPrivateAccessDenied) {
			return deny()
		}
		if rule.kind == PathRegular {
			if e.Links != 1 || e.Size < 256 || e.Size > 256<<20 || e.SHA256 != expectedDigest {
				return deny()
			}
		} else if e.SHA256 != "" {
			return deny()
		}
	}
	return ProtectedPathReview{LayoutConsistent: true}, nil
}
