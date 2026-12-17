/*
 * SCA: OSV-Scanner over every lockfile and manifest it reads, with licences
 * (from deps.dev) and, where Go is installed, call analysis (whether the
 * vulnerable code is called at all).
 *
 * The engine's JSON carries whole advisories (a small repository's is over a
 * megabyte); prune() keeps what Relacel needs per package: the package, its
 * licences, its groups (aliases and the highest CVSS score) and per advisory
 * its id, aliases, summary, severity and the fixed versions for this package.
 */
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {run, clip, parseJson} from '../util.mjs';

/** The fixed versions an advisory names for one package. */
export function fixedFor(vuln, pkg) {
  const fixed = new Set();
  for (const a of vuln.affected ?? []) {
    if (a.package?.name !== pkg.name || (a.package?.ecosystem && pkg.ecosystem && a.package.ecosystem !== pkg.ecosystem)) continue;
    for (const r of a.ranges ?? []) for (const e of r.events ?? []) if (e.fixed) fixed.add(e.fixed);
  }
  return [...fixed];
}

/** The parts of OSV-Scanner's JSON Relacel reads. Paths are made relative to the repository. */
export function prune(out, root = '') {
  const rel = (p) => {
    const s = String(p ?? '');
    const r = root && s.startsWith(root) ? s.slice(root.length).replace(/^\/+/, '') : s;
    return r || s;
  };
  return {
    results: (out?.results ?? []).map((res) => ({
      source: {path: rel(res.source?.path), type: res.source?.type ?? 'lockfile'},
      packages: (res.packages ?? []).map((p) => ({
        package: {name: p.package?.name, version: p.package?.version, ecosystem: p.package?.ecosystem, ...(p.package?.depGroups ? {depGroups: p.package.depGroups} : {})},
        ...(p.licenses ? {licenses: p.licenses} : {}),
        groups: (p.groups ?? []).map((g) => ({ids: g.ids ?? [], aliases: g.aliases ?? [], max_severity: g.max_severity ?? '', ...(g.experimentalAnalysis ? {experimentalAnalysis: g.experimentalAnalysis} : {})})),
        vulnerabilities: (p.vulnerabilities ?? []).map((v) => ({
          id: v.id,
          aliases: v.aliases ?? [],
          summary: clip(v.summary ?? '', 300) || null,
          severity: (v.severity ?? []).map((s) => ({type: s.type, score: s.score})),
          database_specific: v.database_specific ? {severity: v.database_specific.severity ?? null, cwe_ids: v.database_specific.cwe_ids ?? []} : null,
          fixed: fixedFor(v, p.package ?? {}),
          published: v.published ?? null,
        })),
      })),
    })),
  };
}

/* ── Dev-only dependencies, from the lockfiles that say so ─────────────── */

/**
 * Packages only development needs, per lockfile path. npm's are
 * "name@version": a lockfile can hold one version that ships and another
 * only a test tool uses, and a version is development-only when every copy
 * of it is ("devOptional" is not: an optional dependency installs it too).
 * The others (composer, Pipfile, poetry, pnpm) are bare names, every
 * version. Best effort: unreadable files say nothing.
 */
export function devOnly(root, manifests) {
  const out = {};
  for (const m of manifests) {
    const path = join(root, m.path);
    const name = m.path.split('/').pop();
    let text;
    try {
      text = readFileSync(path, 'utf8');
    } catch {
      continue;
    }
    const names = new Set();
    if (name === 'package-lock.json' || name === 'npm-shrinkwrap.json') {
      const j = parseJson(text);
      const ships = new Set();
      for (const [k, v] of Object.entries(j?.packages ?? {})) {
        const at = k.lastIndexOf('node_modules/');
        if (at < 0 || !v?.version) continue;
        const id = `${v.name ?? k.slice(at + 'node_modules/'.length)}@${v.version}`;
        if (v.dev === true) names.add(id);
        else ships.add(id);
      }
      for (const id of ships) names.delete(id);
    } else if (name === 'composer.lock') {
      for (const p of parseJson(text)?.['packages-dev'] ?? []) if (p?.name) names.add(p.name);
    } else if (name === 'Pipfile.lock') {
      const j = parseJson(text);
      const prod = new Set(Object.keys(j?.default ?? {}));
      for (const k of Object.keys(j?.develop ?? {})) if (!prod.has(k)) names.add(k);
    } else if (name === 'poetry.lock') {
      for (const block of text.split(/\n(?=\[\[package\]\])/)) {
        const n = /\nname = "([^"]+)"/.exec(`\n${block}`)?.[1];
        if (n && /\ncategory = "dev"/.test(`\n${block}`)) names.add(n);
      }
    } else if (name === 'pnpm-lock.yaml') {
      /* Direct dev dependencies of the root importer. */
      const section = /importers:\s*\n\s+\.:\s*\n([\s\S]*?)(\n\S|\n {2}\S)/.exec(text)?.[1] ?? '';
      const dev = /devDependencies:\s*\n((?: {6}.*\n?)+)/.exec(section)?.[1] ?? '';
      for (const l of dev.split('\n')) {
        const n = /^ {6}['"]?([^'":\s][^'":]*)['"]?:\s*$/.exec(l)?.[1];
        if (n) names.add(n);
      }
    }
    if (names.size) out[m.path] = [...names].slice(0, 5000);
  }
  return out;
}

/** Leave out the lockfiles the repository said to ignore (never the defaults: every lockfile is read). */
export function dropIgnored(osv, ignored) {
  const counts = {};
  if (!ignored || !Array.isArray(osv?.results)) return counts;
  osv.results = osv.results.filter((r) => {
    const skip = ignored(String(r.source?.path ?? ''));
    if (skip) counts.ignored = (counts.ignored ?? 0) + 1;
    return !skip;
  });
  return counts;
}

export async function scanSca({bin, root, timeoutMs, ignored = null}) {
  const args = ['scan', 'source', '-r', '--format', 'json', '--licenses', '--allow-no-lockfiles', '--x-plugins', 'swift/podfilelock', '--call-analysis=go', root];
  const res = await run(bin, args, {cwd: root, timeoutMs});
  const out = parseJson(res.stdout);
  /* 0: nothing found; 1: vulnerabilities found; 128: no packages. Anything else is a failure. */
  if (!out) {
    if (res.code === 128) return {status: 'ok', osv: {results: []}, reason: null};
    return {status: 'failed', reason: res.timedOut ? 'Timed out.' : clip(res.stderr || `exit ${res.code}`, 500), osv: null};
  }
  const osv = prune(out, root);
  const setAside = dropIgnored(osv, ignored);
  return {status: 'ok', reason: null, osv, setAside};
}
