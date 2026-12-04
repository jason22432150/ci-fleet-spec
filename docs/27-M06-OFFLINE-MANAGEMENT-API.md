# M06-03A — Offline read-only management API handler

Status: implementation pending hosted CI. M06-02B passed CI #151 at 9fb408a1da7dc9127ef31d9ad72e97613ed8ac04, run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47285010088. Dashboard job 144879460962: exact Node 24.22.3/npm 11.19.1, eight locked packages, 27/27 tests, no failed/skipped tests, all three repeated build hashes OK, npm audit reported zero vulnerabilities. macOS 144879461358, Ubuntu 144879461396 and Windows 144879461526 succeeded. This is offline build acceptance, not browser, supply-chain or production acceptance.

## Contract

NewOfflineAPI validates a canonical checkpoint and independently supplied revision, generation and inspection time using InspectStatus. It retains immutable aggregate JSON, not the input checkpoint or caller-created Status. It accepts only an exact literal 127.0.0.1:port or [::1]:port authority with a canonical nonzero port. The caller supplies a high-entropy 32-byte random token encoded as 64 lowercase hexadecimal characters. Only its SHA-256 digest is retained; token format checks do not prove entropy, secrecy or user identity.

The standard-library HTTP handler exposes two authenticated GET routes:

- /api/v1/status: existing aggregate historical Schema v1, with live/admission/release/cleanup flags always false.
- /api/v1/health: handler_available true, controller_ready false, live_status_known false, admission_allowed false. This is not a readiness assertion or liveness of a background process.

Exact configured Host and a loopback RemoteAddr are required. Reject absolute-form targets, Origin, Forwarded and common X-Forwarded headers, cookies, Sec-Fetch-Site, missing/multiple/malformed authorization headers, non-GET methods, query strings, request bodies, transfer encoding and noncanonical escaped request paths. No ServeMux redirects or fallback routes. Token digest comparison is constant time after format validation. All errors use fixed JSON messages and do not echo inputs. Responses are no-store, nosniff, JSON, restrictive CSP and no-referrer; no CORS or cookie issuance.

## Tests

In-memory net/http/httptest request/response tests cover exact historical response and health semantics, invalid token and duplicate headers, nonlocal peers/authority, browser/proxy headers, method/query/body/path rejection, invalid constructor arguments, IPv6 and concurrent reads. Existing hosted three-platform race tests and vet cover the package. No new dependency, workflow, network listener, host mutation or provider operation.

## Remaining gates

This handler does not create a listening socket, daemon, management account, token generator or secret store. Loopback request checks are defense in depth, not proof that the transport is exclusively local; callers must bind the actual listener to loopback, avoid proxies, configure request/header/time limits and disable sensitive request logging. Bearer possession is not a paired user identity. A local process possessing the token can read the snapshot; operating-system permissions, credential lifecycle and trusted IPC remain open. This immutable snapshot is historical; it does not refresh or report present availability. Browser direct calls are intentionally unsupported. Next M06-03B: disposable loopback transport and shutdown contract with tests, no persistent service installation; then explicit local client integration. P00 NO-GO.
