package poc

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

// PermissionEvidence records successful reads only; it cannot establish write permissions.
type PermissionEvidence struct {
	Scope SandboxEvidence `json:"scope"`
	RunnersRead bool `json:"runners_read"`
	VariablesRead bool `json:"variables_read"`
	PullRequestsRead bool `json:"pull_requests_read"`
}

func CheckSandboxPermissions(ctx context.Context, name, token string) (PermissionEvidence, error) {
	client := &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return checkSandboxPermissions(ctx, client, "https://api.github.com", name, token)
}

func checkSandboxPermissions(ctx context.Context, client *http.Client, base, name, token string) (PermissionEvidence, error) {
	scope, err := checkSandbox(ctx, client, base, name, token)
	if err != nil { return PermissionEvidence{}, err }
	evidence := PermissionEvidence{Scope: scope}
	prefix := "/repos/" + name
	// Read one item only. No names, variable values, PR contents or raw bodies are emitted.
	for _, check := range []struct {
		path, key, failure string
		pass *bool
	}{
		{"/actions/runners?per_page=1","runners","runner read check failed",&evidence.RunnersRead},
		{"/actions/variables?per_page=1","variables","variable read check failed",&evidence.VariablesRead},
		{"/pulls?state=all&per_page=1","","pull request read check failed",&evidence.PullRequestsRead},
	} {
		var raw json.RawMessage
		if err := sandboxGET(ctx,client,base,token,prefix+check.path,&raw); err != nil {
			return evidence, errors.New(check.failure)
		}
		if check.key == "" {
			var items []json.RawMessage
			if json.Unmarshal(raw,&items)!=nil || items==nil { return evidence,errors.New(check.failure) }
		} else {
			var object map[string]json.RawMessage
			var count int
			var items []json.RawMessage
			if json.Unmarshal(raw,&object)!=nil || string(object["total_count"])=="null" ||
				json.Unmarshal(object["total_count"],&count)!=nil || count<0 ||
				json.Unmarshal(object[check.key],&items)!=nil || items==nil || len(items)>1 || count<len(items) {
				return evidence,errors.New(check.failure)
			}
		}
		*check.pass=true
	}
	return evidence,nil
}
