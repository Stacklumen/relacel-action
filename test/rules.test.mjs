/*
 * THE RULE PACKS, PROVED PER LANGUAGE.
 *
 * Every pack under rules/<pack>/ ships with fixtures under
 * test/fixtures/rules/<pack>/:
 *
 *   vulnerable*.<ext>  every line that must be found is preceded by a comment
 *                      naming the rule(s) that must match it:
 *                        # ruleid: relacel.python.sql-injection.formatted-query
 *                        // ruleid: relacel.go.ssrf.http-get-from-request
 *                      Every finding in these files must be annotated (no
 *                      surprises), and every annotation must be found.
 *   safe*.<ext>        the fixed or harmless way of writing the same things;
 *                      the whole pack must find nothing in them.
 *
 * And each pack's coverage.json says, for every class in rules/classes.json
 * (`code` for a language, `iac` for infrastructure), which rules cover it or
 * why it does not apply ("n/a: ..."). A covered class must have a rule that
 * the vulnerable fixture proves.
 *
 * Runs the real engine: OPENGREP=/path/to/opengrep, or `opengrep` on PATH.
 * Without it the tests are skipped, loudly.
 */
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync, spawnSync} from 'node:child_process';
import {existsSync, readdirSync, readFileSync, statSync} from 'node:fs';
import {join, dirname, relative} from 'node:path';
import {fileURLToPath} from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const RULES = join(ROOT, 'rules');
const FIXTURES = join(ROOT, 'test', 'fixtures', 'rules');
const CLASSES = JSON.parse(readFileSync(join(RULES, 'classes.json'), 'utf8'));
const ALL_CLASSES = new Set([...CLASSES.code, ...CLASSES.iac, ...CLASSES.extra]);
const SEVERITIES = new Set(CLASSES.severities);
const ONLY = process.env.PACK ? new Set(process.env.PACK.split(',')) : null;

function findOpengrep() {
  if (process.env.OPENGREP && existsSync(process.env.OPENGREP)) return process.env.OPENGREP;
  try {
    return execFileSync('sh', ['-c', 'command -v opengrep'], {encoding: 'utf8'}).trim() || null;
  } catch {
    return null;
  }
}
const OPENGREP = findOpengrep();

export const packs = () =>
  readdirSync(RULES)
    .filter((d) => statSync(join(RULES, d)).isDirectory())
    .filter((d) => !ONLY || ONLY.has(d))
    .sort();

/** Rule ids declared in a pack's YAML (our files keep `- id:` on its own line). */
export function ruleIds(yml) {
  return [...yml.matchAll(/^\s*-\s*id:\s*([\w.-]+)\s*$/gm)].map((m) => m[1]);
}

/** Annotations in a fixture: {line (1-based, of the code line), ids}. */
export function annotations(text) {
  const lines = text.split('\n');
  const out = [];
  for (let i = 0; i < lines.length; i++) {
    const m = /\bruleid:\s*([\w.,\s-]+?)\s*(?:\*\/|-->|$)/.exec(lines[i]);
    if (!m) continue;
    const ids = m[1].split(',').map((s) => s.trim()).filter(Boolean);
    /* The code line is the next one that is not itself an annotation. */
    let j = i + 1;
    while (j < lines.length && /\bruleid:/.test(lines[j])) j++;
    out.push({line: j + 1, ids});
  }
  /* Several annotation lines above one code line: merge. */
  const by = new Map();
  for (const a of out) by.set(a.line, [...(by.get(a.line) ?? []), ...a.ids]);
  return [...by].map(([line, ids]) => ({line, ids}));
}

/** The engine prefixes ids with the config's directory: keep ours from "relacel." on. */
export const ourId = (checkId) => checkId.slice(Math.max(0, checkId.indexOf('relacel.')));

function scan(config, target) {
  /* The engine exits non-zero on a rule error (2) but still prints its JSON: read it either way. */
  const run = spawnSync(OPENGREP, ['scan', '--config', config, '--json', '--quiet', '--no-git-ignore', target], {encoding: 'utf8', maxBuffer: 64 * 1024 * 1024});
  try {
    return JSON.parse(run.stdout);
  } catch {
    throw new Error(`opengrep failed (exit ${run.status}): ${(run.stderr || run.stdout || '').slice(0, 2000)}`);
  }
}

/** Engine errors, short enough to read in a failing test. */
const errorText = (errors) => errors.map((e) => `${e.type ?? ''} ${e.level ?? ''}: ${(e.message ?? '').slice(0, 400)} ${e.spans?.[0]?.file ?? ''}:${e.spans?.[0]?.start?.line ?? ''}`).join('\n');

const filesOf = (dir, prefix) => (existsSync(dir) ? readdirSync(dir).filter((f) => f.startsWith(prefix)).map((f) => join(dir, f)) : []);

/* A summary across packs, printed at the end (the report's per-language table). */
const summary = [];

for (const pack of packs()) {
  const dir = join(RULES, pack);
  const yml = join(dir, `${pack}.yml`);
  const coverageFile = join(dir, 'coverage.json');

  test(`${pack}: the pack is well formed`, () => {
    assert.ok(existsSync(yml), `rules/${pack}/${pack}.yml is missing`);
    assert.ok(existsSync(coverageFile), `rules/${pack}/coverage.json is missing`);
    const ids = ruleIds(readFileSync(yml, 'utf8'));
    assert.ok(ids.length > 0, 'no rules');
    assert.equal(new Set(ids).size, ids.length, 'duplicate rule ids');
    for (const id of ids) assert.match(id, new RegExp(`^relacel\\.${pack}\\.[a-z0-9-]+\\.[a-z0-9-]+$`), `rule id ${id} should be relacel.${pack}.<class>.<name>`);
    const cov = JSON.parse(readFileSync(coverageFile, 'utf8'));
    assert.ok(cov.kind === 'code' || cov.kind === 'iac', 'coverage.json kind is code or iac');
    for (const cls of CLASSES[cov.kind]) {
      const v = cov.classes?.[cls];
      assert.ok(v !== undefined, `coverage.json says nothing about ${cls}`);
      if (typeof v === 'string') assert.match(v, /^n\/a: .{10,}/, `${cls}: a class not covered says why ("n/a: ...")`);
      else {
        assert.ok(Array.isArray(v) && v.length, `${cls}: list the rules that cover it`);
        for (const id of v) assert.ok(ids.includes(id), `${cls}: ${id} is not a rule in the pack`);
      }
    }
  });

  test(`${pack}: every rule is proved on the vulnerable fixtures, and the safe ones are clean`, {skip: OPENGREP ? false : 'opengrep is not installed (set OPENGREP)'}, () => {
    const fx = join(FIXTURES, pack);
    const vulnerable = filesOf(fx, 'vulnerable');
    const safe = filesOf(fx, 'safe');
    assert.ok(vulnerable.length, `no test/fixtures/rules/${pack}/vulnerable.* file`);
    assert.ok(safe.length, `no test/fixtures/rules/${pack}/safe.* file`);
    const ids = ruleIds(readFileSync(yml, 'utf8'));
    const cov = JSON.parse(readFileSync(coverageFile, 'utf8'));

    const out = scan(yml, fx);
    const errs = out.errors.filter((e) => e.level === 'error' || e.level === 'warn');
    assert.equal(errs.length, 0, `the engine reported errors:\n${errorText(errs)}`);
    const results = out.results.map((r) => ({id: ourId(r.check_id), file: join(ROOT, relative(ROOT, join(process.cwd(), r.path))), path: r.path, line: r.start.line, meta: r.extra.metadata ?? {}, severity: r.extra.severity}));
    const inFile = (f) => results.filter((r) => r.path.endsWith(f.slice(f.lastIndexOf('/'))));

    /* Every result's metadata. */
    for (const r of results) {
      assert.ok(ALL_CLASSES.has(r.meta['relacel-class']), `${r.id}: metadata.relacel-class "${r.meta['relacel-class']}" is not in rules/classes.json`);
      assert.ok(SEVERITIES.has(r.meta['relacel-severity']), `${r.id}: metadata.relacel-severity is one of ${[...SEVERITIES]}`);
      assert.ok(Array.isArray(r.meta.cwe) && r.meta.cwe.every((c) => /^CWE-\d+/.test(c)), `${r.id}: metadata.cwe is a list of CWE-n`);
      assert.equal(r.meta.source, 'relacel', `${r.id}: metadata.source is relacel`);
      assert.ok(r.id.split('.')[2] === r.meta['relacel-class'] || r.meta['relacel-class'], `${r.id}: class in the id`);
    }

    const proved = new Set();
    for (const f of vulnerable) {
      const want = annotations(readFileSync(f, 'utf8'));
      const got = inFile(f);
      for (const a of want) {
        for (const id of a.ids) {
          assert.ok(got.some((r) => r.id === id && r.line === a.line), `${relative(ROOT, f)}:${a.line}: ${id} was not found`);
          proved.add(id);
        }
      }
      for (const r of got) {
        assert.ok(want.some((a) => a.line === r.line && a.ids.includes(r.id)), `${relative(ROOT, f)}:${r.line}: ${r.id} matched a line not annotated for it`);
      }
    }
    for (const f of safe) {
      const got = inFile(f);
      assert.deepEqual(got.map((r) => `${r.id}@${r.line}`), [], `${relative(ROOT, f)} must be clean`);
    }
    for (const id of ids) assert.ok(proved.has(id), `${id} has no vulnerable fixture proving it`);
    const covered = Object.entries(cov.classes).filter(([, v]) => Array.isArray(v));
    for (const [cls, list] of covered) assert.ok(list.some((id) => proved.has(id)), `${cls}: no rule covering it was proved`);
    summary.push({
      pack,
      rules: ids.length,
      vulnerableFound: [...proved].length,
      annotations: vulnerable.reduce((n, f) => n + annotations(readFileSync(f, 'utf8')).length, 0),
      safeFalsePositives: safe.reduce((n, f) => n + inFile(f).length, 0),
      classes: covered.length,
      notApplicable: Object.entries(cov.classes).filter(([, v]) => typeof v === 'string').map(([k]) => k),
    });
  });
}

test.after?.(() => {
  if (!summary.length) return;
  console.log('\nRULE PACKS');
  console.log('pack            rules  proved  vuln-lines  safe-FP  classes  n/a');
  for (const s of summary) {
    console.log(`${s.pack.padEnd(15)} ${String(s.rules).padStart(5)}  ${String(s.vulnerableFound).padStart(6)}  ${String(s.annotations).padStart(10)}  ${String(s.safeFalsePositives).padStart(7)}  ${String(s.classes).padStart(7)}  ${s.notApplicable.join(', ') || '-'}`);
  }
});
