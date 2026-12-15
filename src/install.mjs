/*
 * INSTALLING THE ENGINES, VERIFIED.
 *
 * Each engine is downloaded from its own project's GitHub release, at the
 * version pinned in engines.lock.json, and refused unless its SHA-256 is
 * the pinned one. Nothing is fetched from a moving tag or an upstream
 * Action (an upstream scanner Action's tags were force-pushed to malicious
 * commits in March 2026; a pinned digest would have refused that release).
 * Downloads are cached in the runner's tool cache for the rest of the job.
 *
 * For local development only, RELACEL_ENGINE_<NAME>=/path/to/binary uses a
 * binary already on the machine (never set in a workflow).
 */
import {createWriteStream, existsSync, mkdirSync, readFileSync, chmodSync, renameSync, rmSync} from 'node:fs';
import {get} from 'node:https';
import {join, dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {tmpdir} from 'node:os';
import {run, log} from './util.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
export const LOCK = JSON.parse(readFileSync(join(ROOT, 'engines.lock.json'), 'utf8'));

/** The runner's platform as engines.lock.json names it, or null where no engine is published for it. */
export function platformKey(platform = process.platform, arch = process.arch) {
  const os = platform === 'linux' ? 'linux' : platform === 'darwin' ? 'darwin' : null;
  const cpu = arch === 'x64' ? 'x64' : arch === 'arm64' ? 'arm64' : null;
  return os && cpu ? `${os}-${cpu}` : null;
}

/** GET with redirects (GitHub release assets redirect to its object store), into a file; resolves with the SHA-256. */
function download(url, file, redirects = 5) {
  return new Promise((resolve, reject) => {
    const req = get(url, {headers: {'User-Agent': 'relacel-action', Accept: 'application/octet-stream'}, timeout: 120_000}, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        res.resume();
        if (redirects <= 0) return reject(new Error(`too many redirects for ${url}`));
        const next = new URL(res.headers.location, url).toString();
        if (!next.startsWith('https://')) return reject(new Error(`refused a redirect away from https for ${url}`));
        return resolve(download(next, file, redirects - 1));
      }
      if (res.statusCode !== 200) {
        res.resume();
        return reject(new Error(`HTTP ${res.statusCode} for ${url}`));
      }
      const hash = createHash('sha256');
      const out = createWriteStream(file);
      res.on('data', (b) => hash.update(b));
      res.pipe(out);
      out.on('finish', () => resolve(hash.digest('hex')));
      out.on('error', reject);
      res.on('error', reject);
    });
    req.on('timeout', () => req.destroy(new Error(`timed out downloading ${url}`)));
    req.on('error', reject);
  });
}

async function attempt(fn, tries = 3) {
  let last;
  for (let i = 0; i < tries; i++) {
    try {
      return await fn();
    } catch (e) {
      last = e;
      await new Promise((r) => setTimeout(r, 1000 * 2 ** i));
    }
  }
  throw last;
}

/**
 * The path of a verified engine binary. Throws when the platform is not
 * supported, the download fails, or the digest does not match.
 */
export async function install(name, {cacheRoot = process.env.RUNNER_TOOL_CACHE || join(tmpdir(), 'relacel-tools'), lock = LOCK, platform = platformKey()} = {}) {
  const override = process.env[`RELACEL_ENGINE_${name.toUpperCase().replace(/-/g, '_')}`];
  if (override) {
    if (!existsSync(override)) throw new Error(`${name}: RELACEL_ENGINE override ${override} does not exist`);
    log.warn(`${name}: using a local binary from RELACEL_ENGINE_${name.toUpperCase().replace(/-/g, '_')} (development only; not verified).`);
    return override;
  }
  const engine = lock.engines[name];
  if (!engine) throw new Error(`unknown engine ${name}`);
  if (!platform) throw new Error(`${name} is not published for ${process.platform}/${process.arch}; Relacel runs on Linux and macOS runners (x64 and arm64).`);
  const asset = engine.assets[platform];
  if (!asset) throw new Error(`${name} ${engine.version} has no build for ${platform}`);
  const dir = join(cacheRoot, 'relacel', name, engine.version, platform);
  const bin = join(dir, name);
  const stamp = join(dir, '.sha256');
  if (existsSync(bin) && existsSync(stamp) && readFileSync(stamp, 'utf8').trim() === asset.sha256) return bin;

  mkdirSync(dir, {recursive: true});
  const tmp = join(dir, `.download-${process.pid}`);
  const digest = await attempt(() => download(asset.url, tmp));
  if (digest !== asset.sha256) {
    rmSync(tmp, {force: true});
    throw new Error(`${name} ${engine.version}: the download's SHA-256 (${digest}) is not the pinned one (${asset.sha256}). Refusing to run it.`);
  }
  if (asset.kind === 'bin') {
    renameSync(tmp, bin);
  } else if (asset.kind === 'tar.gz') {
    const res = await run('tar', ['-xzf', tmp, '-C', dir, asset.member]);
    rmSync(tmp, {force: true});
    if (res.code !== 0) throw new Error(`${name}: could not unpack (${res.stderr.trim()})`);
    if (asset.member !== name) renameSync(join(dir, asset.member), bin);
  } else {
    throw new Error(`${name}: unknown asset kind ${asset.kind}`);
  }
  chmodSync(bin, 0o755);
  const {writeFileSync} = await import('node:fs');
  writeFileSync(stamp, asset.sha256);
  return bin;
}
