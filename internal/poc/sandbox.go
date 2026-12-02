package poc

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

var repoName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+$`)

type repository struct {
	ID int64 `json:"id"`
	FullName string `json:"full_name"`
	Private bool `json:"private"`
	Visibility string `json:"visibility"`
	Fork bool `json:"fork"`
	Archived bool `json:"archived"`
	Disabled bool `json:"disabled"`
}

type installationRepositories struct {
	TotalCount int `json:"total_count"`
	Repositories []repository `json:"repositories"`
}

// SandboxEvidence deliberately excludes tokens, raw API bodies and repository details.
type SandboxEvidence struct {
	SingleRepository bool `json:"single_repository"`
	PrivateNonFork bool `json:"private_non_fork"`
	MetadataMatches bool `json:"metadata_matches"`
}

// CheckSandbox uses GitHub.com only, with no redirects and no write methods.
func CheckSandbox(ctx context.Context, name, token string) (SandboxEvidence, error) {
	client := &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return checkSandbox(ctx, client, "https://api.github.com", name, token)
}

func checkSandbox(ctx context.Context, client *http.Client, base, name, token string) (SandboxEvidence, error) {
	if !repoName.MatchString(name) || strings.HasSuffix(name, "/.") || strings.HasSuffix(name, "/..") || strings.TrimSpace(token) == "" {
		return SandboxEvidence{}, errors.New("valid repository and installation token required")
	}
	if strings.EqualFold(name, "jason22432150/ci-fleet-spec") {
		return SandboxEvidence{}, errors.New("development repository prohibited")
	}

	var scope installationRepositories
	if err := sandboxGET(ctx, client, base, token, "/installation/repositories?per_page=2", &scope); err != nil { return SandboxEvidence{}, err }
	if scope.TotalCount != 1 || len(scope.Repositories) != 1 { return SandboxEvidence{}, errors.New("installation token must be scoped to exactly one repository") }
	r := scope.Repositories[0]
	if r.ID <= 0 || (strings.EqualFold(name, AppSandboxName) && r.ID != appSandboxID) || !strings.EqualFold(r.FullName, name) || !eligible(r) {
		return SandboxEvidence{}, errors.New("installation repository denied")
	}
	var metadata repository
	if err := sandboxGET(ctx, client, base, token, "/repos/"+name, &metadata); err != nil { return SandboxEvidence{}, err }
	if metadata.ID != r.ID || !strings.EqualFold(metadata.FullName, name) || !eligible(metadata) {
		return SandboxEvidence{}, errors.New("repository metadata denied or changed")
	}
	return SandboxEvidence{true, true, true}, nil
}

func eligible(r repository) bool {
	return r.Private && r.Visibility == "private" && !r.Fork && !r.Archived && !r.Disabled
}

func sandboxGET(ctx context.Context, client *http.Client, base, token, path string, result any) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		if err != nil { return errors.New("request construction failed") }
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		resp, err := client.Do(req)
		if err != nil { return errors.New("GitHub request failed") }
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK { return errors.New("GitHub rejected scope or metadata request") }
		const maxBytes = 1 << 20
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
		if err != nil || len(body) > maxBytes { return errors.New("invalid GitHub response size") }
		if err := json.Unmarshal(body, result); err != nil { return errors.New("invalid GitHub response") }
		return nil
}
