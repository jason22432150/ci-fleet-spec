package poc

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSandboxPreflight(t *testing.T) {
	base := repository{ID: 1, FullName: "example/sandbox", Private: true, Visibility: "private"}
	for _, tc := range []struct {
		name string
		change func(*installationRepositories, *repository)
		status int
		want bool
	}{
		{"private", func(*installationRepositories, *repository){}, 200, true},
		{"multi repo", func(s *installationRepositories, _ *repository){s.TotalCount=2}, 200, false},
		{"public", func(s *installationRepositories, _ *repository){s.Repositories[0].Private=false}, 200, false},
		{"internal", func(s *installationRepositories, _ *repository){s.Repositories[0].Visibility="internal"}, 200, false},
		{"fork", func(_ *installationRepositories, r *repository){r.Fork=true}, 200, false},
		{"archived", func(_ *installationRepositories, r *repository){r.Archived=true}, 200, false},
		{"disabled", func(_ *installationRepositories, r *repository){r.Disabled=true}, 200, false},
		{"changed id", func(_ *installationRepositories, r *repository){r.ID=2}, 200, false},
		{"changed name", func(_ *installationRepositories, r *repository){r.FullName="example/other"}, 200, false},
		{"forbidden", func(*installationRepositories, *repository){}, 403, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scope := installationRepositories{1, []repository{base}}
			metadata := base
			tc.change(&scope, &metadata)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request){
				if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer fake-secret" {
					t.Error("unexpected method or authentication")
					w.WriteHeader(400); return
				}
				w.WriteHeader(tc.status)
				if tc.status != 200 { _, _ = w.Write([]byte("fake-secret")); return }
				switch r.URL.Path {
				case "/installation/repositories": _ = json.NewEncoder(w).Encode(scope)
				case "/repos/example/sandbox": _ = json.NewEncoder(w).Encode(metadata)
				default: t.Error("unexpected endpoint")
				}
			}))
			defer srv.Close()
			got, err := checkSandbox(context.Background(), srv.Client(), srv.URL, "example/sandbox", "fake-secret")
			if (err == nil) != tc.want || got.MetadataMatches != tc.want { t.Fatalf("unexpected evidence: %+v, %v", got, err) }
			if err != nil && strings.Contains(err.Error(), "fake-secret") { t.Fatal("credential leaked") }
		})
	}
}

func TestSandboxRejectsInvalidInput(t *testing.T) {
	for _, name := range []string{"https://github.com/example/sandbox", "example/..", "example/a?x=y", "jason22432150/ci-fleet-spec"} {
		if _, err := CheckSandbox(context.Background(), name, "fake"); err == nil { t.Fatal("invalid scope accepted") }
	}
}
