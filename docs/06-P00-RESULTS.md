# P00 evidence register — incomplete

Scope: credential-free models and hosted checks first; real GitHub App and Native Runner validation remain mandatory before P00 acceptance.

## Documentation findings
- Official actions/scaleset v0.5.0 is the selected Public Preview baseline. Its tagged go.mod requires Go 1.27.3; use the pinned SDK in a separate P00 module. Source: https://github.com/actions/scaleset/tree/v0.5.0
- The SDK exposes repository scope, GitHub App authentication, JIT and scale-set listing. Listener uses the latest TotalAssignedJobs, reports max capacity, and requires explicit acquisition of JobAvailable messages. Initial session statistics and nil polling messages must be handled. These are documented contracts, not live API results.
- Runscaler current README identifies SUL 1.0; use architectural concepts only, no copied code. Source: https://github.com/ysya/runscaler
- This development repository is public; no Native or self-hosted jobs may run here.

## Evidence matrix
| Check | Evidence | Status |
|---|---|---|
| SDK compile, auth input rejection, capacity validation | poc/sdk | CI pending |
| Static route and deny-by-default policy | internal/poc | CI pending |
| Snapshot scaling and unknown/busy reservation | internal/poc | CI pending |
| Hosted platform identity | CI matrix | CI pending |
| Real repo scope, App installation, session/acquisition, JIT, maxCapacity | private sandbox | not tested |
| Native macOS ARM64 / Linux x64 / Windows x64, isolation, cancellation | actual hosts | not tested |
| Variables, matrix/needs migration, rollback, live job evidence | private sandbox | not tested |
| Real restart, idempotent leases and ownership cleanup | actual hosts | not tested |

The models are not a production scheduler or a workflow parser. Candidate idle counts are not permission to delete runners. No actual provisioning, token handling, or workflow mutation exists yet.

## Private smoke preparation
The inactive template at poc/private-hybrid.yml.example is for an explicitly authorized private repository only. Do not run it until a dedicated runner account, scoped GitHub App, approved repository and verified runner binaries are configured. It deliberately has no hosted fallback for the local job, no secrets, no deployment and no checkout of arbitrary repository code. Confirm GitHub runner registration and job logs match the expected local machine; the artifact alone does not establish provenance.

## Decision
GO for credential-free experimentation; NO-GO for real Native execution and P00 acceptance until actual evidence is captured. No change to existing repositories and no billing settings change. Next: verify CI, lock SDK checksums, add scoped API smoke with sanitized evidence, then authorized private sandbox and physical hosts.
