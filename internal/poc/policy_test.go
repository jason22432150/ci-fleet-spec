package poc

import "testing"

func TestRouting(t *testing.T) {
	mac := Target{"macos-15", "macos", "arm64", "15"}
	local := Target{"fleet-macos-arm64", "macos", "arm64", "15"}
	base := Request{Original: mac, Local: local, Mode: LocalOnly, Private: true, Trusted: true, Enabled: true, Literal: true, Compatible: true}
	for _, tc := range []struct {
		name string
		mutate func(*Request)
		want string
		denied bool
	}{
		{"local mac", func(r *Request) {}, local.Label, false},
		{"cloud linux", func(r *Request) { r.Original = Target{"ubuntu-latest", "linux", "amd64", "latest"}; r.Mode = CloudOnly }, "ubuntu-latest", false},
		{"cloud windows", func(r *Request) { r.Original = Target{"windows-latest", "windows", "amd64", "latest"}; r.Mode = CloudOnly }, "windows-latest", false},
		{"public", func(r *Request) { r.Private = false }, "", true},
		{"untrusted", func(r *Request) { r.Trusted = false }, "", true},
		{"disabled", func(r *Request) { r.Enabled = false }, "", true},
		{"expression", func(r *Request) { r.Literal = false }, "", true},
		{"architecture mismatch", func(r *Request) { r.Local.Arch = "amd64" }, "", true},
		{"version mismatch", func(r *Request) { r.Local.Version = "14" }, "", true},
		{"unknown compatibility", func(r *Request) { r.Compatible = false }, "", true},
		{"unknown mode", func(r *Request) { r.Mode = "fallback" }, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := base
			tc.mutate(&r)
			got, err := Route(r)
			if (err != nil) != tc.denied || got != tc.want {
				t.Fatalf("route=%q err=%v", got, err)
			}
		})
	}
}

func TestReconcile(t *testing.T) {
	for _, tc := range []struct {
		name string
		s Snapshot
		want Plan
	}{
		{"zero", Snapshot{Capacity: 3}, Plan{}},
		{"scale up bounded", Snapshot{Assigned: 7, Capacity: 3}, Plan{Create: 3}},
		{"duplicate demand snapshot", Snapshot{Assigned: 3, Capacity: 3, Starting: 3}, Plan{}},
		{"busy retained", Snapshot{Assigned: 0, Capacity: 0, Busy: 2, Idle: 1}, Plan{CandidateIdle: 1}},
		{"unknown reserves", Snapshot{Assigned: 2, Capacity: 2, Unknown: 2}, Plan{}},
		{"drain", Snapshot{Assigned: 3, Capacity: 3, Busy: 1, Idle: 2, Draining: true}, Plan{CandidateIdle: 2}},
		{"back to zero", Snapshot{Capacity: 3, Idle: 2}, Plan{CandidateIdle: 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Reconcile(tc.s)
			if err != nil || got != tc.want {
				t.Fatalf("plan=%+v err=%v want=%+v", got, err, tc.want)
			}
		})
	}
	if _, err := Reconcile(Snapshot{Assigned: -1}); err == nil {
		t.Fatal("negative statistics accepted")
	}
}
