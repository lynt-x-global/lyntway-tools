#!/usr/bin/env node
// Hands every argument to the real binary and returns its exit code.
//
// A wrapper that interprets arguments is a second CLI to keep in step with
// the first. This one does not: it execs and gets out of the way, so
// `npx lyntway <anything>` behaves exactly as the installed binary does.

import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const exe = process.platform === "win32" ? "lyntway.exe" : "lyntway";
const bin = join(here, "..", "vendor", exe);

if (!existsSync(bin)) {
  console.error(
    "lyntway: the binary is not installed for this platform.\n" +
      "  brew install lynt-x-global/lyntway/lyntway\n" +
      "or see https://lyntway.com/docs"
  );
  process.exit(1);
}

// stdio inherit because init asks questions and prints a table; capturing
// it would break the prompt it needs an answer to.
const run = spawnSync(bin, process.argv.slice(2), { stdio: "inherit" });
if (run.error) {
  console.error(`lyntway: ${run.error.message}`);
  process.exit(1);
}
process.exit(run.status ?? 0);
