#!/usr/bin/env node
// Fetches the lyntway binary for this platform and checks it against the
// release's own SHA256SUMS before it is ever made executable.
//
// The checksum is the point of this file. A postinstall script that
// downloads a binary and runs it is a supply-chain hole in the shape of a
// convenience, and "it came from our GitHub" is not a check — it is a
// description of the happy path. Every byte is hashed and compared against
// the sums published beside the archive, and anything that does not match
// is deleted rather than kept for a human to notice later.
//
// The archives live in lynt-x-global/lyntway-tools because that repository
// is public: somebody verifying a receipt is not a customer and cannot be
// asked to authenticate to download the tool that checks it.

import { createHash } from "node:crypto";
import { createWriteStream } from "node:fs";
import { chmod, mkdir, rm, readFile, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";

const here = dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(await readFile(join(here, "package.json"), "utf8"));

// The release to download, which is not this package's own version.
//
// They were the same string until 8 September 2026, and that coupling meant
// a fix to this installer could not ship without cutting a new binary
// release to match — which is exactly what stranded the Windows support:
// the archive was published under v0.2.1 and the npm package that knew how
// to use it could not be, because 0.2.1 was already taken.
const version = pkg.lyntwayTools || pkg.version;

const REPO = "lynt-x-global/lyntway-tools";
const base = `https://github.com/${REPO}/releases/download/v${version}`;

// Go's names, not Node's. The archive is built by goreleaser-style naming
// and a mismatch here downloads a 404 page and calls it a binary.
const goos = { darwin: "darwin", linux: "linux", win32: "windows" }[process.platform];
const goarch = { x64: "amd64", arm64: "arm64" }[process.arch];
const isWindows = process.platform === "win32";

// npm's os and cpu fields are global rather than per-combination, so which
// platform/architecture pairs exist cannot be declared in the manifest and
// has to be checked here.
const built = { darwin: ["amd64", "arm64"], linux: ["amd64", "arm64"], windows: ["amd64", "arm64"] };

if (!goos || !goarch || !built[goos].includes(goarch)) {
  console.error(
    `lyntway: no published binary for ${process.platform}/${process.arch}.\n` +
      `Built: macOS, Linux and Windows on x64 and arm64. Otherwise build it yourself:\n` +
      `  go install github.com/lynt-x-global/lyntway-tools/cmd/lyntway@v${version}`
  );
  // Not a failed install. A dependency that cannot run here should not stop
  // everything else in the tree from installing.
  process.exit(0);
}

// Windows on ARM runs x64 binaries under emulation, and releases up to and
// including v0.7.0 published no arm64 archive. Rather than refuse a machine
// that can in fact run the tool, fall back — and say so, because a person
// debugging slow behaviour on a Copilot+ PC needs to know they are running
// a translated binary. Once the release carries windows_arm64 this branch
// stops being taken on its own.
let wantArch = goarch;
let emulated = false;
if (goos === "windows" && goarch === "arm64") {
  const native = `${base}/lyntway_${version}_windows_arm64.zip`;
  const head = await fetch(native, { method: "HEAD", redirect: "follow" }).catch(() => null);
  if (!head || !head.ok) {
    wantArch = "amd64";
    emulated = true;
  }
}

const archive = isWindows
  ? `lyntway_${version}_${goos}_${wantArch}.zip`
  : `lyntway_${version}_${goos}_${wantArch}.tar.gz`;

async function get(url) {
  const res = await fetch(url, { redirect: "follow" });
  if (!res.ok) throw new Error(`${res.status} ${res.statusText} for ${url}`);
  return Buffer.from(await res.arrayBuffer());
}

try {
  const [tar, sums] = await Promise.all([get(`${base}/${archive}`), get(`${base}/SHA256SUMS`)]);

  // The sums file is "<hex>  <filename>" per line. Only this archive's line
  // matters; a missing line is a failure, never a pass.
  const want = sums
    .toString("utf8")
    .split("\n")
    .map((l) => l.trim().split(/\s+/))
    .find(([, name]) => name === archive)?.[0];

  if (!want) throw new Error(`SHA256SUMS names no entry for ${archive}`);

  const got = createHash("sha256").update(tar).digest("hex");
  if (got !== want) {
    throw new Error(
      `checksum mismatch for ${archive}\n  published: ${want}\n  downloaded: ${got}\n` +
        `Nothing was installed.`
    );
  }

  const dir = join(here, "vendor");
  await mkdir(dir, { recursive: true });
  const tgz = join(dir, archive);
  await writeFile(tgz, tar, { mode: 0o600 });

  // Unpack: tar on macOS/Linux, PowerShell Expand-Archive on Windows.
  if (isWindows) {
    const out = spawnSync("powershell", ["-NoProfile", "-Command",
      `Expand-Archive -Force -Path '${tgz}' -DestinationPath '${dir}'`], { stdio: "inherit" });
    await rm(tgz, { force: true });
    if (out.status !== 0) throw new Error(`could not unpack ${archive}`);
  } else {
    const out = spawnSync("tar", ["-xzf", tgz, "-C", dir], { stdio: "inherit" });
    await rm(tgz, { force: true });
    if (out.status !== 0) throw new Error(`could not unpack ${archive}`);
  }

  // Every binary, not just the first. The archive has always carried four
  // and this checked one, so an archive missing lyntway-mcp or
  // lyntway-dbgateway installed "successfully" and the command failed
  // later with "not installed for this platform" — which reads to a user
  // as us not building for their machine. The chmod matters for the same
  // reason: tar usually preserves the mode, and when a umask or a zip
  // round-trip drops it, the failure is a permission error from a binary
  // the user was told was installed.
  const tools = ["lyntway", "lyntway-verify", "lyntway-mcp", "lyntway-dbgateway"];
  for (const tool of tools) {
    const bin = join(dir, isWindows ? `${tool}.exe` : tool);
    if (!existsSync(bin)) throw new Error(`${archive} did not contain ${tool}`);
    if (!isWindows) await chmod(bin, 0o755);
  }
  if (emulated) {
    console.log(
      `lyntway ${version} installed (x64 build, running under Windows ARM emulation —\n` +
        `  v${version} publishes no native arm64 archive).`
    );
  } else {
    console.log(`lyntway ${version} installed. Run: lyntway connect in a project, or lyntway setup for the whole machine`);
  }
} catch (err) {
  console.error(
    `lyntway: could not install the binary — ${err.message}\n` +
      `Install it directly instead:\n` +
      (isWindows
        ? `  download lyntway_${version}_windows_${wantArch}.zip from\n` +
          `  https://github.com/lynt-x-global/lyntway-tools/releases/tag/v${version}\n` +
          `  and put lyntway.exe on your PATH`
        : `  brew install lynt-x-global/lyntway/lyntway`)
  );
  process.exit(0);
}
