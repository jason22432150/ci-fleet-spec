# M06-02B — Dashboard dependency lock and reproducibility gate

CI #150 at 3c2c6155c1ff96383758034496e1f22a27724e95 succeeded: https://github.com/jason22432150/ci-fleet-spec/actions/runs/47279119905. Dashboard job 144860090870 ran Node 24.22.3 and npm 11.19.1, installed eight packages without lifecycle scripts, passed TypeScript checking and 27/27 Node tests (no failures/skips), and built all three static assets. The original macOS, Windows and Ubuntu Go jobs also succeeded.

## Reviewed dependency lock

Downloaded artifact 15813814091 from that exact run and head SHA. ZIP SHA-256 ce13db3f104cb90bcf0d383ff40971a41b6757fe99c057eaec2235e65d41de48 matches the Actions upload log and artifact metadata. The ZIP contains only package-lock.json (3438 bytes); file SHA-256 e5a0fd9e6bcbab932791f0e936eeb04b15a7868ab729dd7dd2e1890f157b58c4. Committed file Git blob SHA 3da5611aee846a6d2d684468ffa1a2cb229b5de6 matches the downloaded bytes.

Reviewed direct and transitive versions: React and React DOM 19.3.1, @types/react and @types/react-dom 19.2.2, esbuild-wasm 0.25.12, TypeScript 5.9.3, csstype 3.2.4, scheduler 0.28.0. All eight use official npm registry tarball URLs and SHA-512 metadata. This does not independently attest package authors or absence of vulnerabilities.

## Next CI gate

Removed automatic lock generation and temporary lock artifact upload. Require committed lock, exact Node/npm observed versions, manifest/lock matching, reviewed dependency inventory, registry tarball URL and SHA-512 metadata. Install with npm ci and lifecycle scripts disabled. Typecheck, test and build twice, compare SHA-256 of the three static assets, and reject changes to package/lock. Run npm audit with high-or-critical threshold; service errors or reported blocking advisories fail CI. No release artifacts published.

The new locked workflow is pending hosted CI. Two builds in one job check repeatability in that environment only, not independent cross-platform reproducibility. Browser runtime/file-import/CSP/accessibility tests, independent supply-chain review and actual Controller/API/Tauri integration remain outstanding. M06-02 offline build acceptance only after new CI succeeds. P00 remains NO-GO.
