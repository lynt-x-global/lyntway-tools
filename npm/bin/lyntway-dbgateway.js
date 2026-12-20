#!/usr/bin/env node
// Hands every argument to lyntway-dbgateway and returns its exit code.
//
// The only vantage point that exists for a database. The gateway cannot
// proxy a binary wire protocol as HTTP, and the MCP shim cannot see it
// because it is not JSON-RPC over stdio — so without this binary the
// question "what did the agent actually query?" has no answer anybody can
// install. It was written, tested and never published.
//
// Content never leaves the process it runs in: the queries, the results
// and any values found in them stay on that machine, and there is no
// switch that changes it.

import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const exe = process.platform === "win32" ? "lyntway-dbgateway.exe" : "lyntway-dbgateway";
const bin = join(here, "..", "vendor", exe);

if (!existsSync(bin)) {
  console.error(
    "lyntway-dbgateway: the binary is not installed for this platform.\n" +
      "  brew install lynt-x-global/lyntway/lyntway\n" +
      "or see https://lyntway.com/docs"
  );
  process.exit(1);
}

const run = spawnSync(bin, process.argv.slice(2), { stdio: "inherit" });
if (run.error) {
  console.error(`lyntway-dbgateway: ${run.error.message}`);
  process.exit(1);
}
process.exit(run.status ?? 0);
