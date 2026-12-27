#!/usr/bin/env node
// Hands every argument to lyntway-verify and returns its exit code.
//
// Shipped as its own command because verifying is the one thing somebody
// who has never heard of us has to be able to do. A receipt handed to an
// auditor is worth nothing if checking it starts with "clone this repo":
// `npx -p lyntway lyntway-verify -keys keys.json receipt.json` needs no
// account and no install.
//
// Always with `-p lyntway`. Without it npx asks npm for a package named
// after this command, which is not ours — anybody can register it, and the
// bare form then runs whatever they put there.
// TestNobodyIsToldToNpxAnUnregisteredName fails on the bare form anywhere.

import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const exe = process.platform === "win32" ? "lyntway-verify.exe" : "lyntway-verify";
const bin = join(here, "..", "vendor", exe);

if (!existsSync(bin)) {
  console.error(
    "lyntway-verify: the binary is not installed for this platform.\n" +
      "  brew install lynt-x-global/lyntway/lyntway\n" +
      "or see https://lyntway.com/docs"
  );
  process.exit(1);
}

// stdio inherit so the verdict prints as the binary formats it.
const run = spawnSync(bin, process.argv.slice(2), { stdio: "inherit" });
if (run.error) {
  console.error(`lyntway-verify: ${run.error.message}`);
  process.exit(1);
}
process.exit(run.status ?? 0);
