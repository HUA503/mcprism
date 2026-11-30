#!/usr/bin/env node
'use strict';

const { execFileSync, spawnSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { setTimeout: sleep } = require('node:timers/promises');
const { version } = require('../package.json');

const owner = 'HUA503';
const repository = 'mcprism';
const maxArchiveBytes = 128 * 1024 * 1024;
const maxChecksumBytes = 1024 * 1024;

function targetForHost() {
  const platforms = { linux: 'linux', darwin: 'darwin', win32: 'windows' };
  const architectures = { x64: 'amd64', arm64: 'arm64' };
  const goos = platforms[process.platform];
  let goarch = architectures[process.arch];

  if (process.platform === 'linux' && process.arch === 'arm') {
    const armVersion = Number(process.config.variables.arm_version || 0);
    if (armVersion >= 7) goarch = 'arm';
  }
  if (!goos || !goarch) {
    throw new Error(`Unsupported platform: ${process.platform}/${process.arch}`);
  }

  const extension = goos === 'windows' ? '.zip' : '.tar.gz';
  return {
    platform: goos,
    architecture: goarch,
    archive: `mcprism_${goos}_${goarch}${extension}`,
    executable: goos === 'windows' ? 'mcprism.exe' : 'mcprism',
  };
}

function cacheDirectory() {
  if (process.env.MC_PRISM_CACHE) return path.resolve(process.env.MC_PRISM_CACHE);
  if (process.platform === 'win32') {
    return path.join(process.env.LOCALAPPDATA || os.homedir(), 'mcprism', 'npm');
  }
  if (process.platform === 'darwin') {
    return path.join(os.homedir(), 'Library', 'Caches', 'mcprism', 'npm');
  }
  return path.join(process.env.XDG_CACHE_HOME || path.join(os.homedir(), '.cache'), 'mcprism', 'npm');
}

async function download(url, limit) {
  let lastError;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const response = await fetch(url, {
        redirect: 'follow',
        signal: AbortSignal.timeout(60_000),
        headers: { 'User-Agent': 'mcprism-npm-launcher' },
      });
      if (!response.ok) {
        const retryable = response.status === 408 || response.status === 429 || response.status >= 500;
        const error = new Error(`Download failed with HTTP ${response.status}`);
        error.retryable = retryable;
        throw error;
      }

      const declaredSize = Number(response.headers.get('content-length') || 0);
      if (declaredSize > limit) throw Object.assign(new Error('Release asset exceeds the download size limit'), { retryable: false });
      if (!response.body) throw Object.assign(new Error('Release server returned an empty response'), { retryable: false });

      const reader = response.body.getReader();
      const chunks = [];
      let size = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.byteLength;
        if (size > limit) {
          await reader.cancel();
          throw Object.assign(new Error('Release asset exceeds the download size limit'), { retryable: false });
        }
        chunks.push(Buffer.from(value));
      }
      return Buffer.concat(chunks, size);
    } catch (error) {
      lastError = error;
      if (error.retryable === false || attempt === 2) break;
      await sleep(500 * (attempt + 1));
    }
  }
  throw lastError;
}

function expectedChecksum(checksums, archiveName) {
  for (const line of checksums.split(/\r?\n/)) {
    const match = line.match(/^([a-f\d]{64})\s+\*?(.+?)\s*$/i);
    if (match && path.posix.basename(match[2]) === archiveName) return match[1].toLowerCase();
  }
  throw new Error(`No SHA-256 checksum found for ${archiveName}`);
}

function downloadURL(file) {
  let base = process.env.MC_PRISM_RELEASE_BASE;
  if (base) {
    if (/\s/.test(base)) throw new Error('MC_PRISM_RELEASE_BASE must not contain whitespace');
    let parsed;
    try {
      parsed = new URL(base);
    } catch {
      throw new Error('MC_PRISM_RELEASE_BASE must be an HTTPS directory URL');
    }
    if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.search || parsed.hash) {
      throw new Error('MC_PRISM_RELEASE_BASE must be an HTTPS directory URL without credentials, query, or fragment');
    }
    base = base.replace(/\/+$/, '');
  } else {
    base = `https://github.com/${owner}/${repository}/releases/download/v${version}`;
  }
  return `${base}/${encodeURIComponent(file)}`;
}

async function cachedExecutable(target) {
  const targetDirectory = path.join(cacheDirectory(), `v${version}-${target.platform}-${target.architecture}`);
  const executablePath = path.join(targetDirectory, target.executable);
  try {
    const info = await fs.lstat(executablePath);
    if (info.isFile() && info.size > 0) return { targetDirectory, executablePath };
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  return { targetDirectory, executablePath: '' };
}

async function install(target, cached) {
  const root = cacheDirectory();
  await fs.mkdir(root, { recursive: true });
  const temporaryDirectory = await fs.mkdtemp(path.join(root, '.mcprism-download-'));
  const archivePath = path.join(temporaryDirectory, target.archive);
  const extractionDirectory = path.join(temporaryDirectory, 'unpacked');

  try {
    const [archive, checksums] = await Promise.all([
      download(downloadURL(target.archive), maxArchiveBytes),
      download(downloadURL('checksums.txt'), maxChecksumBytes),
    ]);
    const expected = expectedChecksum(checksums.toString('utf8'), target.archive);
    const actual = createHash('sha256').update(archive).digest('hex');
    if (actual !== expected) throw new Error('Release archive SHA-256 checksum does not match');

    await fs.writeFile(archivePath, archive, { mode: 0o600 });
    await fs.mkdir(extractionDirectory);
    const compressed = target.archive.endsWith('.tar.gz');
    const tarArgs = compressed ? ['-tzf', archivePath] : ['-tf', archivePath];
    const entries = execFileSync('tar', tarArgs, { encoding: 'utf8', maxBuffer: 1024 * 1024, windowsHide: true });
    const allowedEntries = new Set([target.executable, 'LICENSE', 'README.md']);
    const listedEntries = entries.split(/\r?\n/).filter(Boolean);
    for (const entry of listedEntries) {
      if (!allowedEntries.has(entry)) {
        throw new Error('Release archive contains an unexpected file path');
      }
    }
    if (listedEntries.filter((entry) => entry === target.executable).length !== 1) {
      throw new Error('Release archive must contain exactly one mcprism executable');
    }
    const extractArgs = compressed
      ? ['-xzf', archivePath, '-C', extractionDirectory]
      : ['-xf', archivePath, '-C', extractionDirectory];
    execFileSync('tar', extractArgs, { stdio: 'ignore', windowsHide: true });

    const extractedExecutable = path.join(extractionDirectory, target.executable);
    const info = await fs.lstat(extractedExecutable);
    if (!info.isFile() || info.size === 0) throw new Error('Release archive does not contain the mcprism executable');

    await fs.mkdir(cached.targetDirectory, { recursive: true });
    try {
      await fs.rename(extractedExecutable, cached.executablePath || path.join(cached.targetDirectory, target.executable));
    } catch (error) {
      const installed = await fs.lstat(path.join(cached.targetDirectory, target.executable)).catch(() => null);
      if (!installed || !installed.isFile() || installed.size === 0) throw error;
    }

    const executablePath = path.join(cached.targetDirectory, target.executable);
    if (process.platform !== 'win32') await fs.chmod(executablePath, 0o755);
    return executablePath;
  } finally {
    await fs.rm(temporaryDirectory, { recursive: true, force: true });
  }
}

async function main() {
  if (!/^\d+\.\d+\.\d+$/.test(version)) throw new Error(`Invalid release version in npm package: ${version}`);
  const target = targetForHost();
  const cached = await cachedExecutable(target);
  const executablePath = cached.executablePath || await install(target, cached);
  const result = spawnSync(executablePath, process.argv.slice(2), {
    stdio: 'inherit',
    windowsHide: true,
  });
  if (result.error) throw result.error;
  if (result.signal) {
    process.kill(process.pid, result.signal);
  } else {
    process.exitCode = result.status ?? 1;
  }
}

main().catch((error) => {
  console.error(`mcprism launcher: ${error.message}`);
  process.exitCode = 1;
});
