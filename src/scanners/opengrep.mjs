/*
 * SAST: Opengrep with Relacel's own rule packs (rules/<pack>/<pack>.yml),
 * only the packs for the languages the repository has. The engine's JSON is
 * turned into SARIF 2.1.0 here, so Relacel's metadata (class, severity,
 * CWE) and a line hash for fingerprinting travel on every rule and result.
 *
 * No source code leaves the runner unless include-snippets is on: a result
 * carries its rule, file, line and a hash of the line, never the line.
 */
import {existsSync, readFileSync} from 'node:fs';
import {join, dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {run, sha256, clip, parseJson} from '../util.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
export const RULES_DIR = join(ROOT, 'rules');

const SECURITY_SEVERITY = {critical: '9.5', high: '8.0', medium: '5.5', low: '3.0'};
const LEVEL = {critical: 'error', high: 'error', medium: 'warning', low: 'note'};
const FROM_ENGINE = {ERROR: 'high', WARNING: 'medium', INFO: 'low'};

/** The pack's version: the date of its newest change, from the pack's coverage.json (or 'dev'). */
export function packInfo(pack) {
  const file = join(RULES_DIR, pack, `${pack}.yml`);
  if (!existsSync(file)) return null;
  const yml = readFileSync(file, 'utf8');
  const rules = [...yml.matchAll(/^\s*-\s*id:\s*([\w.-]+)\s*$/gm)].length;
  const cov = parseJson(readFileSync(join(RULES_DIR, pack, 'coverage.json'), 'utf8')) ?? {};
  return {id: pack, file, rules, version: cov.version ?? sha256(yml).slice(0, 12), kind: cov.kind ?? 'code'};
}

/**
 * A stable hash of a result's line, whitespace collapsed (re-indenting is not
 * a new finding) and independent of the rule, so two engines that flag the
 * same line can be told apart from two that flag different ones. Relacel's
 * fingerprint is the class, the file and this.
 */
export const lineHash = (text) => sha256(String(text ?? '').split('\n')[0].replace(/\s+/g, ' ').trim()).slice(0, 16);

/** Opengrep's JSON as SARIF 2.1.0, with Relacel's properties. */
export function toSarif(out, {version, packs, snippets = false, root = ''}) {
  const prefix = root ? `${root.replace(/\/+$/, '')}/` : null;
  const rel = (p) => {
    const s = String(p ?? '').replace(/^\.\//, '');
    return prefix && s.startsWith(prefix) ? s.slice(prefix.length) : s;
  };
  const rules = new Map();
  const results = [];
  const seen = new Map();
  for (const r of out.results ?? []) {
    const id = r.check_id.slice(Math.max(0, r.check_id.indexOf('relacel.'))) || r.check_id;
    const meta = r.extra?.metadata ?? {};
    const severity = meta['relacel-severity'] ?? FROM_ENGINE[r.extra?.severity] ?? 'medium';
    if (!rules.has(id)) {
      rules.set(id, {
        id,
        shortDescription: {text: clip(r.extra?.message ?? id, 300)},
        fullDescription: {text: clip(r.extra?.message ?? id, 1000)},
        defaultConfiguration: {level: LEVEL[severity] ?? 'warning'},
        properties: {
          'relacel-class': meta['relacel-class'] ?? null,
          'relacel-severity': severity,
          'security-severity': SECURITY_SEVERITY[severity] ?? '5.5',
          cwe: Array.isArray(meta.cwe) ? meta.cwe : [],
          confidence: meta.confidence ?? null,
          tags: ['security', ...(Array.isArray(meta.cwe) ? meta.cwe.map((c) => String(c).split(':')[0].toLowerCase().replace('cwe-', 'external/cwe/cwe-')) : [])],
          pack: id.split('.')[1] ?? null,
          source: meta.source === 'relacel' ? 'relacel' : 'custom',
        },
      });
    }
    const base = lineHash(r.extra?.lines);
    const key = `${rel(r.path)}\n${id}\n${base}`;
    const n = seen.get(key) ?? 0;
    seen.set(key, n + 1);
    results.push({
      ruleId: id,
      level: LEVEL[severity] ?? 'warning',
      message: {text: clip(r.extra?.message ?? id, 1000)},
      locations: [
        {
          physicalLocation: {
            artifactLocation: {uri: rel(r.path)},
            region: {
              startLine: r.start?.line,
              startColumn: r.start?.col,
              endLine: r.end?.line,
              endColumn: r.end?.col,
              ...(snippets && r.extra?.lines ? {snippet: {text: clip(r.extra.lines, 300)}} : {}),
            },
          },
        },
      ],
      partialFingerprints: {primaryLocationLineHash: `${base}:${n + 1}`},
    });
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {driver: {name: 'Opengrep', semanticVersion: version, informationUri: 'https://github.com/opengrep/opengrep', rules: [...rules.values()]}},
        results,
        properties: {packs},
      },
    ],
  };
}

/**
 * Leave out the results `skip` says to (paths.mjs skipCode: generated, test
 * or ignored files the engine read anyway), counted by reason.
 */
export function dropSkipped(out, skip) {
  const counts = {};
  if (!skip || !Array.isArray(out?.results)) return counts;
  out.results = out.results.filter((r) => {
    const why = skip(String(r.path ?? '').replace(/^\.\//, ''));
    if (why) counts[why] = (counts[why] ?? 0) + 1;
    return !why;
  });
  return counts;
}

/** Run the packs. Resolves with the SARIF and what ran; never throws for findings. */
export async function scanSast({bin, root, packs, extraConfigs = [], exclude = [], skip = null, timeoutMs, snippets = false, version}) {
  const infos = packs.map(packInfo).filter(Boolean);
  if (!infos.length && !extraConfigs.length) return {status: 'skipped', reason: 'No language here has a Relacel rule pack.', packs: [], sarif: null, parseErrors: 0};
  const args = ['scan', '--json', '--quiet', '--no-rewrite-rule-ids', '--taint-intrafile', '--timeout', '30', '--max-target-bytes', '2000000'];
  for (const p of infos) args.push('--config', p.file);
  for (const c of extraConfigs) args.push('--config', c);
  for (const e of exclude) args.push('--exclude', e);
  /* Run from the checkout on '.', so every path is relative to it. */
  args.push('.');
  const res = await run(bin, args, {cwd: root, timeoutMs});
  const out = parseJson(res.stdout);
  if (!out) return {status: 'failed', reason: res.timedOut ? 'Timed out.' : clip(res.stderr || `exit ${res.code}`, 500), packs: infos, sarif: null, parseErrors: 0};
  const setAside = dropSkipped(out, skip);
  const errors = out.errors ?? [];
  const ruleErrors = errors.filter((e) => /rule/i.test(e.type ?? '') && e.level === 'error');
  const parseErrors = errors.filter((e) => /syntax|parse|lexical/i.test(e.type ?? '')).length;
  return {
    status: ruleErrors.length ? 'partial' : 'ok',
    reason: ruleErrors.length ? clip(ruleErrors.map((e) => e.message).join('; '), 500) : null,
    packs: infos.map(({id, rules, version: v, kind}) => ({id, rules, version: v, kind})),
    sarif: toSarif(out, {version, packs: infos.map((p) => p.id), snippets, root}),
    parseErrors,
    scanned: Array.isArray(out.paths?.scanned) ? out.paths.scanned.length : null,
    setAside,
  };
}
