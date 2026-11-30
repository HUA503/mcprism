#!/usr/bin/env node
"use strict";

const { createHash } = require("node:crypto");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { version } = require("../package.json");

const repository = "HUA503/mcprism";
const maxDownloadBytes = 64 * 1024 * 1024;

function target() {
  const platform = process.platform === "win32" ? "windows" : process.platform;
  const architectures = { x64: "amd64", arm64: "arm64", arm: "arm" };
  const arch = architectures[process.arch];

  if (!["linux", "darwin", "windows"].includes(platform) || !arch) {
    throw new Error(`unsupported platform: ${process.platform}/${process.arch}`);
  }
  if (platform !== "linux" && arch === "arm") {
    throw new Error("32-bit ARM is supported on Linux ARMv7 only");
  }
  return { platform, arch };
}

function cacheRoot() {
  if (process.platform === "win32") {
    return path.join(process.env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local"), "mcprism", "npm");
  }
  if (process.platform === "darwin") {
    return path.join(os.homedir(), "Library", "Caches", "mcprism", "npm");
  }
  return path.join(process.env.XDG_CACHE_HOME || path.join(os.homedir(), ".cache"), "mcprism", "npm");
}

async function fetchBuffer(url, label) {
  const response = await fetch(url, { signal: AbortSignal.timeout(90000) });
  if (!response.ok) {
    throw new Error(`could not download ${label}: HTTP ${response.status} (${url})`);
  }
  const declaredSize = Number(response.headers.get("content-length") || 0);
  if (declaredSize > maxDownloadBytes) {
    throw new Error(`${label} exceeds the ${maxDownloadBytes} byte download limit`);
  }
  const data = Buffer.from(await response.arrayBuffer());
  if (data.length > maxDownloadBytes) {
    throw new Error(`${label} exceeds the ${maxDownloadBytes} byte download limit`);
  }
  return data;
}

async function regularFile(file) {
  try {
    const info = await fs.lstat(file);
    return info.isFile() && !info.isSymbolicLink();
  } catch (error) {
    if (error.code === "ENOENT") return false;
    throw error;
  }
}

async function downloadBinary() {
  if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(version)) {
    throw new Error(`invalid package version: ${version}`);
  }

  const { platform, arch } = target();
  const binaryName = platform === "windows" ? "mcprism.exe" : "mcprism";
  const archiveName = `mcprism_${platform}_${arch}.${platform === "windows" ? "zip" : "tar.gz"}`;
  const releaseBase = `https://github.com/${repository}/releases/download/v${version}`;
  const versionCache = path.join(cacheRoot(), `v${version}-${platform}-${arch}`);
  const binaryPath = path.join(versionCache, binaryName);

  if (await regularFile(binaryPath)) return binaryPath;

  await fs.mkdir(versionCache, { recursive: true });
  const tempDir = await fs.mkdtemp(path.join(versionCache, ".download-"));
  try {
    const checksums = await fetchBuffer(`${releaseBase}/checksums.txt`, "release checksums");
    const checksumLine = checksums.toString("utf8").split(/\r?\n/).find((line) => {
      const fields = line.trim().split(/\s+/);
      return fields.length >= 2 && fields[1].replace(/^\*/, "") === archiveName;
    });
    if (!checksumLine) throw new Error(`release checksums do not include ${archiveName}`);
    const expected = checksumLine.trim().split(/\s+/)[0].toLowerCase();
    if (!/^[a-f0-9]{64}$/.test(expected)) throw new Error(`invalid SHA-256 entry for ${archiveName}`);

    const archive = await fetchBuffer(`${releaseBase}/${archiveName}`, archiveName);
    const actual = createHash("sha256").update(archive).digest("hex");
    if (actual !== expected) throw new Error(`SHA-256 mismatch for ${archiveName}`);

    const archivePath = path.join(tempDir, archiveName);
    const extractDir = path.join(tempDir, "extracted");
    await fs.writeFile(archivePath, archive, { flag: "wx" });
    await fs.mkdir(extractDir);
    const extraction = spawnSync("tar", ["-xf", archivePath, "-C", extractDir], {
      stdio: "ignore",
      windowsHide: true,
    });
    if (extraction.error) {
      throw new Error(`could not run tar to unpack ${archiveName}: ${extraction.error.message}`);
    }
    if (extraction.status !== 0) throw new Error(`could not unpack ${archiveName} with tar`);

    const extractedBinary = path.join(extractDir, binaryName);
    if (!(await regularFile(extractedBinary))) {
      throw new Error(`${archiveName} did not contain a regular ${binaryName} file`);
    }
    if (platform !== "windows") await fs.chmod(extractedBinary, 0o755);

    try {
      await fs.rename(extractedBinary, binaryPath);
    } catch (error) {
      // Another invocation may have populated the same version cache first.
      if (!(await regularFile(binaryPath))) throw error;
    }
    return binaryPath;
  } finally {
    await fs.rm(tempDir, { recursive: true, force: true });
  }
}

async function main() {
  const binaryPath = await downloadBinary();
  const result = spawnSync(binaryPath, process.argv.slice(2), {
    stdio: "inherit",
    windowsHide: false,
  });
  if (result.error) throw result.error;
  process.exit(result.status === null ? 1 : result.status);
}

main().catch((error) => {
  console.error(`mcprism: ${error.message}`);
  process.exitCode = 1;
});
