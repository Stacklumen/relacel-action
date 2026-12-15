/*
 * INFRASTRUCTURE AS CODE AND CONTAINERS: Trivy.
 *
 *   config  Terraform, CloudFormation, Kubernetes, Helm charts and
 *           Dockerfiles in the checkout, as SARIF (Relacel reads SARIF from
 *           any engine the same way).
 *   images  the container images named in the `images` input (an image the
 *           workflow just built, or one it pulls), their OS and language
 *           packages' vulnerabilities. Sent in the same shape as the
 *           dependency engine's results, with type "image".
 */
import {mkdtempSync, readFileSync, rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {run, clip, parseJson} from '../util.mjs';
import {lineHash} from './opengrep.mjs';

/** The hash of a file's line, as the code engine's results carry it (lineHash), or null. */
function hashOfLine(root, uri, line, cache) {
  if (!uri || !line) return null;
  let lines = cache.get(uri);
  if (lines === undefined) {
    try {
      lines = readFileSync(join(root, uri), 'utf8').split('\n');
    } catch {
      lines = null;
    }
    cache.set(uri, lines);
  }
  const text = lines?.[line - 1];
  return text === undefined ? null : lineHash(text);
}

const SKIP = ['node_modules', 'vendor', '.git', '.terraform'];

export async function scanConfig({bin, root, timeoutMs, skip = null}) {
  const dir = mkdtempSync(join(tmpdir(), 'relacel-tv-'));
  const report = join(dir, 'config.sarif');
  try {
    const res = await run(bin, ['config', '--quiet', '--format', 'sarif', '--output', report, '--exit-code', '0', '--skip-dirs', SKIP.join(','), root], {cwd: root, timeoutMs, env: {TRIVY_DISABLE_VEX_NOTICE: 'true'}});
    let sarif = null;
    try {
      sarif = parseJson(readFileSync(report, 'utf8'));
    } catch {
      /* Said below. */
    }
    if (!sarif) return {status: 'failed', reason: res.timedOut ? 'Timed out.' : clip(res.stderr || `exit ${res.code}`, 500), sarif: null};
    /* Trivy's result messages repeat the file and severity in several lines: the first line of its "Message:" is enough.
       Each result gets the same line hash the code engine's results carry, so the two can be matched on the server. */
    const cache = new Map();
    const seen = new Map();
    /* Test fixtures, generated and ignored files (paths.mjs skipCode): left out, counted. */
    const setAside = {};
    for (const run of sarif.runs ?? []) {
      run.results = (run.results ?? []).filter((r) => {
        const why = skip ? skip(String(r.locations?.[0]?.physicalLocation?.artifactLocation?.uri ?? '').replace(/^\.\//, '')) : null;
        if (why) setAside[why] = (setAside[why] ?? 0) + 1;
        return !why;
      });
    }
    for (const r of sarif.runs?.[0]?.results ?? []) {
      const msg = /Message: ([^\n]+)/.exec(r.message?.text ?? '')?.[1];
      if (msg) r.message.text = clip(msg, 500);
      const loc = r.locations?.[0]?.physicalLocation;
      const h = hashOfLine(root, loc?.artifactLocation?.uri, loc?.region?.startLine, cache);
      if (h) {
        const key = `${loc.artifactLocation.uri}\n${r.ruleId}\n${h}`;
        const n = (seen.get(key) ?? 0) + 1;
        seen.set(key, n);
        r.partialFingerprints = {...(r.partialFingerprints ?? {}), primaryLocationLineHash: `${h}:${n}`};
      }
    }
    return {status: 'ok', reason: null, sarif, setAside};
  } finally {
    rmSync(dir, {recursive: true, force: true});
  }
}

/** Trivy's image JSON in the dependency engine's shape: one result per image target, its packages and their advisories. */
export function imageAsOsv(image, out) {
  const results = [];
  for (const t of out?.Results ?? []) {
    const byPkg = new Map();
    for (const v of t.Vulnerabilities ?? []) {
      const key = `${v.PkgName}@${v.InstalledVersion}`;
      const held = byPkg.get(key) ?? {package: {name: v.PkgName, version: v.InstalledVersion, ecosystem: t.Type || t.Class || 'os'}, groups: [], vulnerabilities: []};
      const score = Math.max(0, ...Object.values(v.CVSS ?? {}).map((c) => Number(c?.V3Score ?? c?.V2Score ?? 0)));
      held.groups.push({ids: [v.VulnerabilityID], aliases: [v.VulnerabilityID], max_severity: score ? String(score) : ''});
      held.vulnerabilities.push({
        id: v.VulnerabilityID,
        aliases: [],
        summary: clip(v.Title ?? '', 300) || null,
        severity: [],
        database_specific: {severity: v.Severity ?? null, cwe_ids: v.CweIDs ?? []},
        fixed: v.FixedVersion ? v.FixedVersion.split(/,\s*/) : [],
        published: v.PublishedDate ?? null,
      });
      byPkg.set(key, held);
    }
    if (byPkg.size) results.push({source: {path: `${image} (${t.Target})`, type: 'image'}, packages: [...byPkg.values()]});
  }
  return results;
}

export async function scanImages({bin, images, timeoutMs}) {
  const results = [];
  const failed = [];
  for (const image of images) {
    const dir = mkdtempSync(join(tmpdir(), 'relacel-ti-'));
    const report = join(dir, 'image.json');
    try {
      const res = await run(bin, ['image', '--quiet', '--format', 'json', '--scanners', 'vuln', '--output', report, '--exit-code', '0', image], {timeoutMs, env: {TRIVY_DISABLE_VEX_NOTICE: 'true'}});
      let out = null;
      try {
        out = parseJson(readFileSync(report, 'utf8'));
      } catch {
        /* Said below. */
      }
      if (!out) failed.push(`${image}: ${clip(res.stderr || `exit ${res.code}`, 200)}`);
      else results.push(...imageAsOsv(image, out));
    } finally {
      rmSync(dir, {recursive: true, force: true});
    }
  }
  return {status: failed.length && !results.length ? 'failed' : failed.length ? 'partial' : 'ok', reason: failed.join('; ') || null, osv: {results}};
}
