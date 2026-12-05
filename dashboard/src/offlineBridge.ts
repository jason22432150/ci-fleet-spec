// Versioned, constant diagnostic handshake. It is not source
// authentication, controller health or an authorization decision.
export type OfflineBridgeState = "unavailable" | "offline-v1";
type Invoke = (command: string, args: Record<string, never>) => Promise<unknown>;
export async function readOfflineBridge(invoke: Invoke | undefined, timeoutMs = 2000): Promise<OfflineBridgeState> {
  if (typeof invoke !== "function") return "unavailable";
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const value = await Promise.race([
      Promise.resolve().then(() => invoke("offline_bridge_info", {})),
      new Promise<undefined>(resolve => { timer = setTimeout(() => resolve(undefined), timeoutMs); }),
    ]);
    return value === "cifleet-offline-bridge-v1" ? "offline-v1" : "unavailable";
  } catch {
    return "unavailable";
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}
export function readDesktopBridge(): Promise<OfflineBridgeState> {
  // Keep the version-specific Tauri runtime adapter in a single module.
  // No global public API, dynamic command names, tokens or caller data.
  const runtime = (window as unknown as { __TAURI_INTERNALS__?: { invoke?: Invoke } }).__TAURI_INTERNALS__;
  return readOfflineBridge(runtime?.invoke?.bind(runtime));
}
