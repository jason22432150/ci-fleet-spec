# P00 offline JIT bootstrap compatibility review (Runner v2.338.2)

Status: **NO-GO for live Job**. Version-only Intel probe is complete; do not rerun it. This review is not a new runtime layout approval or production launch implementation.

## Source-backed order and incompatible layouts

Pinned upstream:
- [Program.Main / MainAsync](https://github.com/actions/runner/blob/v2.338.2/src/Runner.Listener/Program.cs): LoadAndSetEnv, construct HostContext, platform/ancestor checks, parse commands.
- [HostContext](https://github.com/actions/runner/blob/v2.338.2/src/Runner.Common/HostContext.cs): constructor calls LoadDefaultUserAgents. Existing credentials read through IOUtil.LoadObject; existing .runner required nonempty, parsed settings used for agent/pool user agent.
- [IOUtil](https://github.com/actions/runner/blob/v2.338.2/src/Runner.Sdk/Util/IOUtil.cs): required LoadObject rejects empty or null result.
- [Runner.ExecuteCommand](https://github.com/actions/runner/blob/v2.338.2/src/Runner.Listener/Runner.cs): GetJitConfig, outer Base64 JSON dictionary, inner Base64 bytes, Path.Combine root/key, File.WriteAllBytes and Hidden attribute, reload user agents, LoadSettings. JIT writes occur AFTER initial HostContext, not before.
- [ConfigurationStore / RunnerSettings](https://github.com/actions/runner/blob/v2.338.2/src/Runner.Common/ConfigurationStore.cs): SaveCredential/SaveSettings and migrated variants delete then recreate, DeleteSettings/DeleteCredential remove both variants.
- [CredentialManager](https://github.com/actions/runner/blob/v2.338.2/src/Runner.Listener/Configuration/CredentialManager.cs), [OAuthCredential](https://github.com/actions/runner/blob/v2.338.2/src/Runner.Listener/Configuration/OAuthCredential.cs), [RSAFileKeyManager](https://github.com/actions/runner/blob/v2.338.2/src/Runner.Listener/Configuration/RSAFileKeyManager.cs): separate scheme/provider selection, OAuth clientId/authorization URL/endpoint and RSA parameters import. Actual service response and exact scheme are not verified by this review.

| Candidate | Initial HostContext | JIT write | Refresh/recreate | Disposition |
|---|---|---|---|---|
| Existing empty three placeholders | Incompatible with required .runner | Existing direct write possible if reached | Recreate denied | Reject |
| Unconfigured version-only | Actual version-only initialization passed | Root add_file denied | Recreate denied | Diagnostic only |
| Broad root add_file grant | Missing config can pass initial read | Can create config AND arbitrary root entries | Not a safe narrow policy | Reject under current policy |
| Private pre-seed of exact verified service-issued bytes before exposure (design option only) | Candidate for review | Existing-file overwrite may be possible | Recreate still denied | Not implemented/approved |

Do not use fake runner IDs, fake credentials or dummy .runner files to bypass startup. Do not grant arbitrary root creation, change system ACLs, patch official Runner or change production gate to make tests pass. The old JIT candidate is retained for offline structural evidence, not a usable launch layout.

## Identity/format review added

The current ValidateNativeJITLayout only checks a strict outer file list, bounded canonical Base64, and three policy fields in .runner; nonempty credential/RSA bytes are not proof of a valid credential schema. New internal reviewNativeJITRunnerSettings tests a synthetic nonsecret .runner JSON against a valid NativeJobBinding: exact AgentId, deterministic AgentName matching the existing SDK name derivation, independently expected PoolId, fixed WorkFolder, Ephemeral and DisableUpdate. PoolId is NOT inferred from SetID or the pool-0 route. This conservative candidate requires explicit PoolId, including zero; upstream EmitDefaultValue=false may omit it, so actual service compatibility is unverified. No caller outside offline tests; no token/key parsing, raw data reporting, network, file creation or launch. Unknown settings and credential fields are not thereby approved.

## Next independent design work

Review whether pre-seeding exact service-issued configuration into a protected PRIVATE candidate (before any ACL exposure) is viable with the existing in-memory FD0 handoff and exact job approval; compare with other supported launch modes. This option introduces secret-at-rest/lifetime/recovery obligations, must not persist credentials in controller journal/evidence/logs, and requires separate review of schema, trusted service endpoint binding, native credential ownership, file replacement/refresh and updater paths. No real payload should be requested just for this review. Start with source-backed offline synthetic structural validation and negative tests, then decide a narrowly scoped non-production test. Do not claim that disabling updates prevents all refresh/credential replacement or that a successful initial launch establishes containment. Remain NO-GO pending a separate live trust decision, exact scope/approval, protected Supervisor, and separately authorized Actions Write/dispatch.
