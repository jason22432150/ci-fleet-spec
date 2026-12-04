import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
const read = path => readFileSync(new URL("../src-tauri/" + path, import.meta.url), "utf8");
const config = JSON.parse(read("tauri.conf.json"));
const source = read("src/main.rs");
test("only local bundled assets, no dev server or sidecar", () => {
  assert.deepEqual(config.build, { frontendDist: "../dist" });
  assert.equal(config.bundle.active, false);
  assert.deepEqual(Object.keys(config.bundle).sort(), ["active", "icon"]);
  assert.deepEqual(config.app.windows, []);
});
test("no global API, capabilities or asset filesystem access", () => {
  assert.equal(config.app.withGlobalTauri, false);
  assert.deepEqual(config.app.security.capabilities, []);
  assert.deepEqual(config.app.security.assetProtocol, { enable: false, scope: [] });
  assert.equal(existsSync(new URL("../src-tauri/capabilities", import.meta.url)), false);
  assert.match(config.app.security.csp, /(?:^|; )connect-src 'none'(?:;|$)/);
});
test("desktop entry point uses local app only, no commands or plugins", () => {
  assert.match(source, /WebviewUrl::App\("index.html"\.into\(\)\)/);
  assert.match(source, /\.devtools\(false\)/);
  assert.match(source, /\.on_navigation\(/);
  assert.match(source, /NewWindowResponse::Deny/);
  assert.doesNotMatch(source, /invoke_handler|#\[tauri::command\]|\.plugin\(|WebviewUrl::External|std::process::Command/);
});
