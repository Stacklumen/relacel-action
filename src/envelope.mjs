/*
 * THE ENVELOPE: what the Action sends Relacel after a scan (schema
 * relacel.scan/v1). Engine results ride in standard shapes (SARIF 2.1.0 for
 * code and infrastructure, the dependency engine's JSON for packages, a
 * redacted list for secrets) beside what Relacel needs to say what was
 * covered: the languages, infrastructure and manifests found, and every
 * engine that ran, its version, its rule packs, how long it took, whether
 * it finished and what it set aside (counts by reason). Matches the secrets
 * engine judged not to be secrets travel as fingerprints and a reason
 * (secretsSetAside), so Relacel can close an earlier report of one.
 *
 * Bounded: gzip-compressed it must fit Relacel's limit (MAX_GZIP). When it
 * does not, the least important results are dropped first (low severity
 * code results, then medium, then advisory summaries) and `truncated` says
 * so, so the screen never shows a partial run as a whole one.
 */
import {gzipSync} from 'node:zlib';

export const SCHEMA = 'relacel.scan/v1';
export const MAX_GZIP = 3_800_000;

export function buildEnvelope({actionVersion, commit, repository, startedAt, finishedAt, detected, engines, history, sarif, osv, secrets, secretsSetAside, devOnly}) {
  const parsed = new Set((osv?.results ?? []).filter((r) => r.source?.type !== 'image').map((r) => r.source?.path));
  return {
    schema: SCHEMA,
    action: {version: actionVersion},
    repository: {fullName: repository ?? null},
    commit,
    startedAt,
    finishedAt,
    languages: detected.languages.map(({id, name, files, bytes, pack}) => ({id, name, files, bytes, pack})),
    infra: detected.infra.map(({id, name, files, pack, iac}) => ({id, name, files, pack, iac})),
    manifests: detected.manifests.map((m) => ({...m, read: m.readable && (parsed.size ? parsed.has(m.path) || [...parsed].some((p) => p.endsWith(`/${m.path}`) || p === m.path) : false)})),
    engines,
    history: history ?? null,
    results: {sarif: sarif ?? [], osv: osv ?? {results: []}, secrets: secrets ?? [], secretsSetAside: secretsSetAside ?? [], devOnly: devOnly ?? {}},
    truncated: {sarif: false, osv: false, secrets: false},
  };
}

const sizeOf = (env) => gzipSync(Buffer.from(JSON.stringify(env))).length;

const levelRank = {note: 0, warning: 1, error: 2};

/** Drop the least important results until the compressed envelope fits. Mutates and returns it. */
export function fit(env, max = MAX_GZIP) {
  if (sizeOf(env) <= max) return env;
  for (const floor of ['note', 'warning']) {
    for (const s of env.results.sarif) {
      for (const run of s.log?.runs ?? []) {
        const before = run.results?.length ?? 0;
        run.results = (run.results ?? []).filter((r) => (levelRank[r.level ?? 'warning'] ?? 1) > levelRank[floor]);
        if (run.results.length < before) env.truncated.sarif = true;
      }
    }
    if (sizeOf(env) <= max) return env;
  }
  for (const r of env.results.osv.results ?? []) {
    for (const p of r.packages ?? []) for (const v of p.vulnerabilities ?? []) v.summary = null;
  }
  env.truncated.osv = true;
  if (sizeOf(env) <= max) return env;
  /* Last resort: keep the most severe packages per lockfile. */
  for (const r of env.results.osv.results ?? []) {
    r.packages = (r.packages ?? [])
      .sort((a, b) => Math.max(0, ...b.groups.map((g) => Number(g.max_severity) || 0)) - Math.max(0, ...a.groups.map((g) => Number(g.max_severity) || 0)))
      .slice(0, 200);
  }
  if (sizeOf(env) <= max) return env;
  env.results.secretsSetAside = (env.results.secretsSetAside ?? []).slice(0, 500);
  env.results.secrets = env.results.secrets.slice(0, 500);
  env.truncated.secrets = true;
  return env;
}

export const gzipEnvelope = (env) => gzipSync(Buffer.from(JSON.stringify(env)));
