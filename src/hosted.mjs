/*
 * RELACEL'S OWN RUNNER: the same scan as the Action (scan.mjs), run by
 * Relacel itself in an isolated, short-lived sandbox it starts for one
 * repository, so a customer needs nothing in their repository for Relacel
 * Security to scan it.
 *
 *   node src/hosted.mjs <config.json>
 *
 * The sandbox's runner has already put the repository's default branch at
 * `root` with a bounded history (Relacel's own code does that, with a
 * short-lived, read-only token this process never sees). This writes the
 * envelope, gzip-compressed, to <out>/envelope.json.gz and prints one line
 * of JSON saying how it went: counts and engine states only, never a path,
 * a line of code or a secret. It sends nothing anywhere; Relacel reads the
 * file back out of the sandbox and then destroys the sandbox.
 *
 * config.json:
 *   root          the checkout
 *   out           where the envelope goes
 *   repository    owner/name
 *   commit        {sha, ref, event}
 *   history       'full', 'none', or the commit Relacel last read the history through
 *   shallowNote   what to say about the bounded history (e.g. "the newest 1,000 commits")
 *   engines       which engines (default: all four)
 *   timeoutMinutes  per engine (default 10)
 */
import {mkdirSync, readFileSync, writeFileSync} from 'node:fs';
import {join, dirname, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {scan, ENGINES} from './scan.mjs';
import {gzipEnvelope} from './envelope.mjs';
import {platformKey} from './install.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const VERSION = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')).version;

/** The config, checked: anything missing or of the wrong shape is refused before a scan starts. */
export function readConfig(raw) {
  const c = raw && typeof raw === 'object' ? raw : {};
  const str = (v) => (typeof v === 'string' && v.trim() ? v.trim() : null);
  const root = str(c.root);
  const out = str(c.out);
  if (!root || !out) throw new Error('config: root and out are required');
  const history = c.history === 'none' || c.history === 'full' ? c.history : /^[0-9a-f]{40}$/.test(String(c.history ?? '')) ? c.history : 'full';
  const engines = Array.isArray(c.engines) ? c.engines.filter((e) => ENGINES.includes(e)) : ENGINES;
  const minutes = Number(c.timeoutMinutes);
  const commit = c.commit && typeof c.commit === 'object' ? c.commit : {};
  return {
    root: resolve(root),
    out: resolve(out),
    repository: str(c.repository),
    commit: {sha: str(commit.sha), ref: str(commit.ref), event: str(commit.event) ?? 'relacel', pullRequest: null, baseRef: null, baseSha: null, defaultBranch: str(commit.defaultBranch)},
    history,
    shallowNote: str(c.shallowNote),
    engines,
    timeoutMs: (Number.isFinite(minutes) && minutes > 0 ? Math.min(minutes, 60) : 10) * 60_000,
  };
}

export async function hosted(config) {
  const c = readConfig(config);
  if (!platformKey()) throw new Error(`no engine builds for ${process.platform}/${process.arch}`);
  mkdirSync(c.out, {recursive: true});
  const {env, engines, detected} = await scan({
    root: c.root,
    enabled: new Set(c.engines),
    history: c.history,
    deepen: false,
    shallowNote: c.shallowNote,
    timeoutMs: c.timeoutMs,
    snippets: false,
    commit: c.commit,
    repository: c.repository,
    version: VERSION,
    quiet: true,
  });
  const gz = gzipEnvelope(env);
  writeFileSync(join(c.out, 'envelope.json.gz'), gz);
  return {
    ok: true,
    version: VERSION,
    bytes: gz.length,
    engines: engines.map((e) => ({id: e.id, status: e.status, durationMs: e.durationMs})),
    languages: detected.languages.length,
    manifests: detected.manifests.length,
    truncated: env.truncated,
  };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const path = process.argv[2];
  hosted(path ? JSON.parse(readFileSync(path, 'utf8')) : {})
    .then((r) => process.stdout.write(`${JSON.stringify(r)}\n`))
    .catch((e) => {
      /* The message only: an engine's own error text can quote the repository. */
      process.stdout.write(`${JSON.stringify({ok: false, error: String(e?.message ?? e).split('\n')[0].slice(0, 200)})}\n`);
      process.exitCode = 1;
    });
}
