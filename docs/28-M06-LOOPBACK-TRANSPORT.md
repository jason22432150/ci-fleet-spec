# M06-03B — Disposable loopback HTTP transport

Status: implementation pending hosted CI. M06-03A passed CI #152 at d36ea3d027bb97e8191a2732e2ae38126856fd19, run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47288262099. Ubuntu job 144890137751, Windows 144890137912, macOS 144890138028 and dashboard 144890138066 all succeeded. Raw Go logs confirm 31 TestOfflineAPI and 10 TestSQLiteDriver PASS lines per platform, no Go FAIL/SKIP, modules verified.

## Transport

StartOfflineServer is an explicit library entry point, not a CLI command or installed service. It binds tcp4 on 127.0.0.1:0 (OS-assigned ephemeral port), creates a cryptographically random 32-byte session token, validates the historical checkpoint through NewOfflineAPI, and closes the listener on constructor failure. The handler owns only immutable aggregate data and a token digest. The caller receives the token once for in-memory use; never pass it via a URL, process arguments, files or logs. No TLS, proxy, LAN binding or browser direct calls.

The server limits accepted connections to 16 using a bounded listener. Kernel backlog is separate. Read-header timeout 2s, read/write timeout 3s, idle timeout 2s, MaxHeaderBytes 8 KiB (Go permits internal read-buffer overhead), keep-alives disabled. The handler continues to reject request bodies, queries, non-GET requests, unexpected authority and browser/proxy headers. Standard-library server error logging is discarded. HTTP parser-generated errors may precede handler JSON/header processing and are not covered by its response schema.

Shutdown uses a caller deadline capped at two seconds and falls back to closing active connections if graceful drain fails. Parent context cancellation closes the listener and HTTP connections directly. Done reports Serve loop exit, not successful completion of external operations. No background service installation, actual Controller readiness, runner launch, provider request, DB access or mutation is performed. The caller must shut down the disposable server when done.

## Tests

Real ephemeral loopback TCP/HTTP tests cover authenticated status/health, unauthorized and cross-session access, wrong Host, query rejection, oversized headers, incomplete-header timeout, repeat shutdown, cancellation with an incomplete request, invalid construction and bounded-listener slot release/close wakeup. Tests run in existing hosted Go race matrix. No new dependency or workflow.

## Limits and next step

This is a short-lived historical diagnostics transport, not a hardened local IPC or production identity boundary. Loopback HTTP is plaintext and other local processes can attempt connections; token possession is not user authentication. No rate limit beyond connection count and timeouts; denial of service by local processes remains possible. Returned token lifetime/handling belongs to caller, and no persistent credential store, rotation protocol or production service exists. IPv4-only transport deliberately avoids configurable bind addresses; the prior handler's IPv6 test is not an IPv6 transport acceptance. New CI pending; no real user hardware changes. Next M06-03C: bounded explicit native client with no proxy/redirect and response validation. P00 NO-GO.
