import { build } from "esbuild-wasm";
import { mkdir, copyFile } from "node:fs/promises";
await mkdir("dist", { recursive: true });
await build({ entryPoints: ["src/main.tsx"], bundle: true, minify: true, jsx: "automatic",
  platform: "browser", format: "iife", target: "es2022", outfile: "dist/app.js",
  define: { "process.env.NODE_ENV": JSON.stringify("production") }, legalComments: "inline" });
await copyFile("index.html", "dist/index.html");
await copyFile("styles.css", "dist/styles.css");
