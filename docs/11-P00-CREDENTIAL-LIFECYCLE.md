# P00 JIT credential lifecycle — decision gate

Status: NO-GO. Design only; not authorization. Current production initializer/launch gates remain closed. All existing Intel diagnostic tools and fixtures retained.

## What is established

- Actual Intel credential-free Listener version probe succeeded only with absent config files, on the separately approved independent version-only fixture. This does not prove a live JIT startup.
- Pinned v2.338.2 startup constructs HostContext before parsing JIT input. Empty .runner is incompatible with initialization; absent files cannot be created under the narrow existing root ACL. No fake config, broad root add_file, patched Runner or relaxed verifier.
- Hosted synthetic preseed tree, exact nonsecret intent/completion records and cooperative local filesystem reservation interlock passed their previous CI. No real schema, service issuance, secret ownership or process containment established. Existing publication rejects an initialization reservation; no initialized publication route is enabled.
- The SDK jobJITCredential keeps the opaque payload in a Go string, stores only nonsecret identity in the journal, discards by dropping the string reference. FD0/environment handoff avoids arguments/controller disk, not same-UID or privileged memory inspection. Go strings, JSON/Base64/RSA temporaries, copies and crash dumps do not promise zeroization. No credential value or digest in persisted evidence/logs.

## Candidate lifecycle (not implemented for live secrets)

| Phase | Required condition | Failure disposition |
| --- | --- | --- |
| Before issuance | Explicit trust decision, exact sandbox workflow/commit/identity, verified dedicated account, separately authorized service/API scope and protected supervisor; one-shot intent | No remote request; retain nonsecret state |
| Receipt | Verified authenticated service transport and exact response/independent runner lookup; independently sourced expectations; bound deadline and single consumer | No reissue or retry; retain nonsecret runner ID, quarantine |
| Review | Strict bounded envelope, settings/credential/RSA review, independently expected identity and endpoint; verify service lifetime where available | Discard reachable references; no raw diagnostic content |
| Private initialization | Only if secret-at-rest policy explicitly permits it; exact service bytes under protected private ancestors, dedicated owner/mode, no credential export or evidence copy | Retain inaccessible state, record only nonsecret failure; do not blindly preserve exposed secrets or assert revocation |
| Exposure and launch | Same approved attempt, verified protected supervisor, fresh exact binding and approved lifetime, strict ACL/readback and one-shot admission; no automatic restart | Deny launch on any uncertainty; no alternate fallback |
| End or abnormal termination | Independent remote runner/session disposition, local process/access boundary, explicit credential recovery policy | Quarantine and operator review; no automatic cleanup/reuse or claim of secure erasure |

A locally imposed deadline limits our handling window only; it is not a verified service credential expiry. Do not infer expiry or authenticity from an unverified JWT. Service OAuth/RSA refresh behavior, revocation/deletion and crash recovery need evidence and a reviewed authority. No assumption that removal of a local file or deletion of a runner immediately revokes every token. FileVault is useful at rest but cannot isolate a running same-UID process or guarantee secure erasure from APFS snapshots/backups.

## Narrow operator decision before live implementation

A: trusted-private Native, exactly one controlled sandbox Job. Keeps original product intent; requires explicit acceptance of same-UID interference, Runner process/descendant persistence, bounded secret-at-rest in the private Runtime and refresh incompatibility risk. No automatic recovery or reuse. Must still design concrete credential disposal/revocation and initialized publication, verify real service contract and install protected supervisor under separate approval. This decision does not by itself authorize credential issuance, API write scope, a Job or host mutation.

B: independently disposable execution environment. Prefer when those residual risks are unacceptable; design isolated macOS guest/provider lifecycle and externally verified destruction before any live job. Native remains credential-free diagnostic. No assertion current hardware supports an acceptable guest or provider.

Prior diagnostic-only A consent is not a live trust decision. Default remains NO-GO; do not ask for pasted token or actual JIT payload to resolve these design questions. Continue non-live controller/provider work if the operator chooses to defer this decision. No new host commands in this document.
