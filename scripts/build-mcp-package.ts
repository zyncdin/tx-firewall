#!/usr/bin/env bun
import { chmodSync, copyFileSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

const root = resolve(import.meta.dir, "..");
const outDir = resolve(root, "packages", "mcp-client", "dist");
const outFile = resolve(outDir, "cli.mjs");

mkdirSync(outDir, { recursive: true });

const result = await Bun.build({
  entrypoints: [resolve(root, "src", "mcp", "stdio.ts")],
  outdir: outDir,
  naming: "cli.mjs",
  target: "node",
  format: "esm",
  minify: true,
});

if (!result.success) {
  for (const log of result.logs) console.error(log);
  process.exit(1);
}

const raw = readFileSync(outFile, "utf8").replace(/^#!.*\r?\n/, "");
writeFileSync(outFile, `#!/usr/bin/env node\n${raw}`, "utf8");
try {
  chmodSync(outFile, 0o755);
} catch {
  // chmod is a no-op on Windows
}

copyFileSync(resolve(root, "SKILL.md"), resolve(root, "packages", "mcp-client", "SKILL.md"));

const kb = (statSync(outFile).size / 1024).toFixed(1);
console.log(`Built packages/mcp-client/dist/cli.mjs (${kb} KB, Node >= 18 + Bun compatible)`);
