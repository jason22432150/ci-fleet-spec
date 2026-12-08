import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
const read = path => readFileSync(new URL("../src-tauri/" + path, import.meta.url), "utf8");
const config = JSON.parse(read("tauri.conf.json"));
const source = read("src/main.rs");
test("only local bundled assets, no dev server or sidecar", () => {
  assert.deepEqual(config.build, { frontendDist: "../dist" });
  assert.equal(config.bundle.active, false);
  assert.deepEqual(config.bundle.icon, ["icons/icon.png", "icons/icon.ico"]);
  assert.deepEqual(Object.keys(config.bundle).sort(), ["active", "icon"]);
  assert.deepEqual(config.app.windows, []);
});
const expectedCapability = [{ identifier: "offline-main", description: "Only the bundled main webview may read constant offline bridge metadata.", local: true, webviews: ["main"], permissions: ["allow-offline-bridge-info"] }];
test("no global API, only scoped capability and no asset filesystem access", () => {
  assert.equal(config.app.withGlobalTauri, false);
  assert.deepEqual(config.app.security.capabilities, expectedCapability);
  assert.deepEqual(config.app.security.assetProtocol, { enable: false, scope: [] });
  assert.equal(existsSync(new URL("../src-tauri/capabilities", import.meta.url)), false);
  assert.match(config.app.security.csp, /(?:^|; )connect-src 'none'(?:;|$)/);
});
test("desktop entry point uses local app only, no plugins or external launch", () => {
  assert.match(source, /WebviewUrl::App\("index.html"\.into\(\)\)/);
  assert.match(source, /\.devtools\(false\)/);
  assert.match(source, /\.on_navigation\(/);
  assert.match(source, /NewWindowResponse::Deny/);
  assert.doesNotMatch(source, /\.plugin\(|WebviewUrl::External|std::process::Command/);
});

test("only the fixed command is registered and included in the app ACL", () => {
  const build = read("build.rs");
  assert.match(build, /AppManifest::new\(\)\.commands\(&\["offline_bridge_info"\]\)/);
  assert.equal((build.match(/\.commands\(/g) || []).length, 1);
  assert.equal((source.match(/#\[tauri::command\]/g) || []).length, 1);
  assert.match(source, /generate_handler!\[offline_bridge_info\]/);
  assert.equal((source.match(/\.invoke_handler\(/g) || []).length, 1);
  assert.match(source, /webview\.label\(\) != "main"/);
  assert.match(source, /Ok\("cifleet-offline-bridge-v1"\)/);
  assert.equal(existsSync(new URL("../src-tauri/capabilities", import.meta.url)), false);
  assert.equal(existsSync(new URL("../src-tauri/permissions", import.meta.url)), false);
  assert.doesNotMatch(source, /\.plugin\(|\.register_uri_scheme_protocol\(/);
  assert.doesNotMatch(read("Cargo.toml"), /tauri-plugin-|sidecar/);
});
test("security config has exactly one local grant and restrictive asset policy", () => {
  assert.deepEqual(Object.keys(config.app).sort(), ["security", "windows", "withGlobalTauri"]);
  assert.deepEqual(Object.keys(config.app.security).sort(), ["assetProtocol", "capabilities", "csp"]);
  assert.deepEqual(config.app.security.capabilities, expectedCapability);
  const directives = Object.fromEntries(config.app.security.csp.split(";").map(part => {
    const [name, ...values] = part.trim().split(/\s+/);
    return [name, values.join(" ")];
  }));
  assert.deepEqual(directives, {
    "default-src": "'none'", "script-src": "'self'", "style-src": "'self'",
    "connect-src": "'none'", "img-src": "'none'", "font-src": "'none'",
    "object-src": "'none'", "base-uri": "'none'", "form-action": "'none'", "frame-src": "'none'",
  });
});
