import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const manifest = JSON.parse(readFileSync("package.json", "utf8"));
const lock = JSON.parse(readFileSync("package-lock.json", "utf8"));
assert.equal(lock.lockfileVersion, 3);
assert.equal(lock.name, manifest.name);
assert.equal(lock.version, manifest.version);
const packages = lock.packages;
assert.ok(packages && packages[""]);
assert.deepEqual(packages[""].dependencies, manifest.dependencies);
assert.deepEqual(packages[""].devDependencies, manifest.devDependencies);
const direct = { ...manifest.dependencies, ...manifest.devDependencies };
const reviewed = { ...direct, csstype: "3.2.4", scheduler: "0.28.0" };
assert.deepEqual(Object.keys(packages).sort(), ["", ...Object.keys(reviewed).map(n => "node_modules/" + n)].sort());
for (const [name, version] of Object.entries(reviewed)) {
  assert.match(version, /^\d+\.\d+\.\d+$/);
  const p = packages["node_modules/" + name];
  assert.equal(p.version, version);
  assert.equal(p.resolved, "https://registry.npmjs.org/" + name + "/-/" + name.split("/").at(-1) + "-" + version + ".tgz");
  assert.match(p.integrity, /^sha512-[A-Za-z0-9+/]{86}==$/);
  assert.equal(Buffer.from(p.integrity.slice(7), "base64").length, 64);
  assert.ok(!p.link && !p.hasInstallScript && !p.inBundle && !p.optional);
}
console.log("Reviewed exact dependency set, official registry and SHA-512 metadata verified (8 packages)");
