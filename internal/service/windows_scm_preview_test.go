package service

import "testing"

func syntheticWindowsSCMPreviews() []WindowsSCMPreviewEntry {
	controller, _ := windowsSCMPreview(ControllerRole)
	agent, _ := windowsSCMPreview(AgentRole)
	return []WindowsSCMPreviewEntry{controller, agent}
}

func TestWindowsSCMPreviewIsInert(t *testing.T) {
	for _, role := range []Role{ControllerRole, AgentRole} {
		entry, ok := windowsSCMPreview(role)
		if !ok || entry.Role != role || entry.ServiceName == "" ||
			entry.DisplayName == "" || entry.ServiceType != 0x10 ||
			entry.StartType != 0x4 || entry.ErrorControl != 0x1 ||
			entry.BinaryPath != "" || entry.AccountName != "" ||
			len(entry.Dependencies) != 0 || entry.Interactive ||
			entry.DelayedAutoStart || entry.FailureRestart {
			t.Fatalf("unsafe proposed service: %+v", entry)
		}
	}
	if entry, ok := windowsSCMPreview(RunnerRole); ok || entry != (WindowsSCMPreviewEntry{}) {
		t.Fatal("runner service preview unexpectedly available")
	}
	if result, err := ReviewWindowsSCMPreviews(syntheticWindowsSCMPreviews()); err != nil ||
		result != (WindowsSCMPreviewReview{PreviewConsistent: true}) {
		t.Fatalf("valid inert preview rejected: %+v, %v", result, err)
	}
	reversed := syntheticWindowsSCMPreviews()
	reversed[0], reversed[1] = reversed[1], reversed[0]
	if _, err := ReviewWindowsSCMPreviews(reversed); err != nil {
		t.Fatal("role order must not affect offline review:", err)
	}
}

func TestWindowsSCMPreviewDenials(t *testing.T) {
	cases := []struct {
		name string
		edit func([]WindowsSCMPreviewEntry) []WindowsSCMPreviewEntry
	}{
		{"no entries", func(_ []WindowsSCMPreviewEntry) []WindowsSCMPreviewEntry { return nil }},
		{"one role", func(e []WindowsSCMPreviewEntry) []WindowsSCMPreviewEntry { return e[:1] }},
		{"extra role", func(e []WindowsSCMPreviewEntry) []WindowsSCMPreviewEntry { return append(e, e[0]) }},
		{"duplicate role", func(e []WindowsSCMPreviewEntry) []WindowsSCMPreviewEntry { e[1] = e[0]; return e }},
		{"unknown role", func(e []WindowsSCMPreviewEntry) []WindowsSCMPreviewEntry { e[1].Role = RunnerRole; return e }},
		{"service name", func(e []WindowsSCMPreviewEntry) []WindowsSCMPreviewEntry { e[0].ServiceName = "CIFleetController"; return e }},
		{"case variant", func(e []WindowsSCMPreviewEntry) []WindowsSCMPreviewEntry { e[0].ServiceName = "cifleetpreviewcontroller"; return e }},
		{"display name", func(e []WindowsSCMPreviewEntry) []WindowsSCMPreviewEntry { e[0].DisplayName = "other"; return e }},
		{"shared process", func(e []WindowsSCMPreviewEntry) []WindowsSCMPreviewEntry { e[0].ServiceType = 0x20; return e }},
		{"interactive service", func(e []WindowsSCMPreviewEntry) []WindowsSCMPreviewEntry { e[0].Interactive = true; return e }},
		{"auto start", func(e []WindowsSCMPreviewEntry) []WindowsSCMPreviewEntry { e[0].StartType = 0x2; return e }},
		{"manual start", func(e []WindowsSCMPreviewEntry) []WindowsSCMPreviewEntry { e[0].StartType = 0x3; return e }},
		{"delay start", func(e []WindowsSCMPreviewEntry) []WindowsSCMPreviewEntry { e[0].DelayedAutoStart = true; return e }},
		{"error control", func(e []WindowsSCMPreviewEntry) []WindowsSCMPreviewEntry { e[0].ErrorControl = 0; return e }},
		{"binary path", func(e []WindowsSCMPreviewEntry) []WindowsSCMPreviewEntry { e[0].BinaryPath = "C:\\Windows\\System32\\cmd.exe"; return e }},
		{"account", func(e []WindowsSCMPreviewEntry) []WindowsSCMPreviewEntry { e[0].AccountName = "LocalSystem"; return e }},
		{"dependency", func(e []WindowsSCMPreviewEntry) []WindowsSCMPreviewEntry { e[0].Dependencies = []string{"RpcSs"}; return e }},
		{"non-nil empty dependencies", func(e []WindowsSCMPreviewEntry) []WindowsSCMPreviewEntry { e[0].Dependencies = []string{}; return e }},
		{"failure restart", func(e []WindowsSCMPreviewEntry) []WindowsSCMPreviewEntry { e[0].FailureRestart = true; return e }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bad := tc.edit(syntheticWindowsSCMPreviews())
			out, err := ReviewWindowsSCMPreviews(bad)
			if err != ErrWindowsSCMPreview || out != (WindowsSCMPreviewReview{}) {
				t.Fatalf("unsafe preview accepted: %+v, %v", out, err)
			}
		})
	}
}
