#!/usr/bin/env node
// Hands every argument to lyntway-mcp and returns its exit code.
//
// It was in the archive and not on the PATH. npm installed the binary into
// vendor/ and linked only lyntway and lyntway-verify, so an npm user — the
// majority, since npx is the first line on our own homepage — could not
// govern MCP tool results at all, while a Homebrew user could. Nothing
// said so. The binary was sitting two directories away.
//
// This matters more than the other two: a tool result carrying a customer
// record is the disclosure the shim exists to prevent, and it is inspected
// on the machine precisely so it does not have to be sent anywhere to be
// checked. Shipping that capability and not connecting it is the worst of
// both — the code is written, the claim is made, and the user does not
// have it.

import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const exe = process.platform === "win32" ? "lyntway-mcp.exe" : "lyntway-mcp";
const bin = join(here, "..", "vendor", exe);

if (!existsSync(bin)) {
  console.error(
    "lyntway-mcp: the binary is not installed for this platform.\n" +
      "  brew install lynt-x-global/lyntway/lyntway\n" +
      "or see https://lyntway.com/docs"
  );
  process.exit(1);
}

// stdio inherit: the shim speaks JSON-RPC over stdio to the editor on one
// side and the wrapped server on the other, so anything this process wrote
// into that stream would corrupt the protocol.
const run = spawnSync(bin, process.argv.slice(2), { stdio: "inherit" });
if (run.error) {
  console.error(`lyntway-mcp: ${run.error.message}`);
  process.exit(1);
}
process.exit(run.status ?? 0);
