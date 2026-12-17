/*
 * The Action's own parts, without the network: the pinned engines, language
 * and manifest detection, the dependency engine's output pruned, secrets
 * redacted and fingerprinted, the code engine's output as SARIF, the
 * envelope bounded, and the report it writes.
 */
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, mkdirSync, writeFileSync, readFileSync} from 'node:fs';
import {join, dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {gunzipSync} from 'node:zlib';
import {LOCK, platformKey} from '../src/install.mjs';
import {detect, infraKind} from '../src/languages.mjs';
import {prune, devOnly, fixedFor} from '../src/scanners/osv.mjs';
import {secretOf, maskedLineHash, fingerprintSecret} from '../src/scanners/gitleaks.mjs';
import {toSarif, lineHash, packInfo} from '../src/scanners/opengrep.mjs';
import {imageAsOsv} from '../src/scanners/trivy.mjs';
import {buildEnvelope, fit, gzipEnvelope, SCHEMA} from '../src/envelope.mjs';
import {annotationsOf, commitOf, summaryMarkdown} from '../src/report.mjs';
import {randomBytes} from 'node:crypto';
/* A provider-shaped prefix, put together at run time so no file in this public repository holds one. */
const LIVE = ['sk', 'live', ''].join('_');

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const sample = (f) => JSON.parse(readFileSync(join(ROOT, 'test', 'samples', f), 'utf8'));

test('every engine is pinned for Linux and macOS, x64 and arm64, to its own project’s release, with a SHA-256', () => {
  for (const [name, e] of Object.entries(LOCK.engines)) {
    assert.match(e.version, /^\d+\.\d+\.\d+$/);
    assert.ok(['Apache-2.0', 'MIT', 'LGPL-2.1'].includes(e.license), `${name} licence recorded`);
    for (const p of ['linux-x64', 'linux-arm64', 'darwin-x64', 'darwin-arm64']) {
      const a = e.assets[p];
      assert.ok(a, `${name} ${p}`);
      assert.match(a.sha256, /^[0-9a-f]{64}$/);
      assert.ok(a.url.startsWith(`${e.project}/releases/download/v${e.version}/`), `${name} ${p} downloads from its project, at the pinned version`);
      assert.ok(a.kind === 'bin' || (a.kind === 'tar.gz' && a.member));
    }
  }
  assert.equal(platformKey('linux', 'x64'), 'linux-x64');
  assert.equal(platformKey('darwin', 'arm64'), 'darwin-arm64');
  assert.equal(platformKey('win32', 'x64'), null);
});

test('no engine is taken from an upstream GitHub Action or a moving tag', () => {
  const yml = readFileSync(join(ROOT, 'action.yml'), 'utf8') + readFileSync(join(ROOT, '.github', 'workflows', 'scan.yml'), 'utf8');
  assert.doesNotMatch(yml, /uses:\s*(aquasecurity|gitleaks|google\/osv-scanner|opengrep)\//);
  for (const m of yml.matchAll(/uses:\s*([\w.-]+\/[\w.-]+)@([\w.-]+)/g)) {
    if (m[1] === 'Stacklumen/relacel-action') continue;
    assert.match(m[2], /^[0-9a-f]{40}$/, `${m[1]} is pinned to a commit`);
  }
});

function tree(files) {
  const root = mkdtempSync(join(tmpdir(), 'relacel-detect-'));
  for (const [p, text] of Object.entries(files)) {
    mkdirSync(join(root, dirname(p)), {recursive: true});
    writeFileSync(join(root, p), text);
  }
  return root;
}

test('languages, infrastructure and manifests are found, each with its rule pack, and gaps are named', async () => {
  const files = {
    'web/app.ts': 'export const a = 1;\n',
    'web/package.json': '{}',
    'web/package-lock.json': '{}',
    'api/main.py': 'print(1)\n',
    'api/pyproject.toml': '[project]\n',
    'svc/main.go': 'package main\n',
    'svc/go.mod': 'module x\n',
    'lib/Thing.kt': 'class Thing\n',
    'lib/build.gradle.kts': '',
    'tools/run.lua': 'print(1)\n',
    'infra/main.tf': 'resource "x" "y" {}\n',
    'k8s/deploy.yaml': 'apiVersion: apps/v1\nkind: Deployment\n',
    'cfn/stack.yaml': 'AWSTemplateFormatVersion: "2010-09-09"\nResources: {}\n',
    'Dockerfile': 'FROM node:22\n',
    'chart/Chart.yaml': 'name: x\n',
    'node_modules/dep/index.js': 'ignored',
  };
  const root = tree(files);
  const d = await detect(root, {files: Object.keys(files)});
  const ids = d.languages.map((l) => l.id);
  for (const l of ['typescript', 'python', 'go', 'kotlin', 'lua']) assert.ok(ids.includes(l), l);
  assert.ok(!ids.includes('javascript'), 'vendored code is not the repository’s');
  assert.equal(d.languages.find((l) => l.id === 'lua').pack, null, 'a language with no pack is a named gap');
  assert.deepEqual(d.infra.map((i) => i.id).sort(), ['cloudformation', 'dockerfile', 'helm', 'kubernetes', 'terraform']);
  assert.ok(d.packs.includes('javascript') && d.packs.includes('python') && d.packs.includes('terraform') && d.packs.includes('cloudformation'));
  const m = (p) => d.manifests.find((x) => x.path === p);
  assert.equal(m('web/package-lock.json').readable, true);
  assert.equal(m('web/package.json'), undefined, 'a manifest beside its lockfile is no gap');
  assert.equal(m('api/pyproject.toml').readable, false);
  assert.match(m('api/pyproject.toml').hint, /lockfile/);
  assert.equal(m('lib/build.gradle.kts').readable, false);
  assert.equal(infraKind(root, 'k8s/deploy.yaml'), 'kubernetes');
  assert.equal(infraKind(root, 'cfn/stack.yaml'), 'cloudformation');
});

test('the dependency engine’s output, pruned: per package its licences, groups and, per advisory, only what Relacel reads', () => {
  const raw = sample('osv-scanner.raw.json');
  const before = JSON.stringify(raw).length;
  const p = prune(raw, '/home/runner/work/site/site');
  const after = JSON.stringify(p).length;
  assert.ok(after < before / 3, `pruned to ${after} of ${before} bytes`);
  const lodash = p.results[0].packages.find((x) => x.package.name === 'lodash');
  assert.deepEqual(lodash.licenses, ['MIT']);
  assert.equal(lodash.groups.length, 5);
  const v = lodash.vulnerabilities.find((x) => x.id === 'GHSA-35jh-r3h4-6jhm');
  assert.deepEqual(v.fixed, ['4.17.21']);
  assert.equal(v.database_specific.severity, 'HIGH');
  assert.equal(v.affected, undefined);
  assert.equal(v.details, undefined);
  assert.deepEqual(fixedFor({affected: [{package: {name: 'a'}, ranges: [{events: [{introduced: '0'}, {fixed: '1.2'}]}]}, {package: {name: 'b'}, ranges: [{events: [{fixed: '9'}]}]}]}, {name: 'a'}), ['1.2']);
});

test('dev-only packages from the lockfiles that say so', () => {
  const root = tree({
    'package-lock.json': JSON.stringify({packages: {'': {}, 'node_modules/a': {version: '1'}, 'node_modules/b': {version: '1', dev: true}, 'node_modules/x/node_modules/c': {version: '1', devOptional: true}}}),
    'composer.lock': JSON.stringify({packages: [{name: 'p/q'}], 'packages-dev': [{name: 'phpunit/phpunit'}]}),
    'Pipfile.lock': JSON.stringify({default: {requests: {}}, develop: {pytest: {}, requests: {}}}),
  });
  const out = devOnly(root, [{path: 'package-lock.json'}, {path: 'composer.lock'}, {path: 'Pipfile.lock'}]);
  assert.deepEqual(out['package-lock.json'], ['b@1'], 'an optional dependency installs c too');
  assert.deepEqual(out['composer.lock'], ['phpunit/phpunit']);
  assert.deepEqual(out['Pipfile.lock'], ['pytest']);
});

test('dev-only is said by version: a copy that ships is never called development-only', () => {
  const root = tree({
    'package-lock.json': JSON.stringify({packages: {
      '': {},
      'node_modules/vite': {version: '6.4.2'},
      'node_modules/vitest/node_modules/vite': {version: '5.4.21', dev: true},
      'node_modules/semver': {version: '6.3.1'},
      'node_modules/tool/node_modules/semver': {version: '6.3.1', dev: true},
      'node_modules/@scope/kit': {version: '2.0.0', dev: true},
      'node_modules/alias': {name: 'real', version: '3.0.0', dev: true},
    }}),
  });
  assert.deepEqual(devOnly(root, [{path: 'package-lock.json'}])['package-lock.json'].sort(), ['@scope/kit@2.0.0', 'real@3.0.0', 'vite@5.4.21']);
});

test('secrets: no value, no author or email, a fingerprint from the masked line (files) or the commit (history)', () => {
  const root = tree({'api/settings.py': `STRIPE_KEY = "${LIVE}abcdefghijklmnopqrstuvwx"\n`});
  const [raw] = sample('gitleaks-git.json');
  assert.equal(raw.Secret, 'REDACTED');
  const past = secretOf(raw, {root, current: false});
  assert.equal(past.commit, raw.Commit);
  assert.equal(past.current, false);
  for (const k of ['Email', 'Author', 'Message', 'email', 'author', 'Secret', 'Match']) assert.equal(past[k], undefined, `${k} not sent`);
  assert.ok(!JSON.stringify(past).includes('example.com'));
  const now = secretOf({RuleID: 'stripe-access-token', File: 'api/settings.py', StartLine: 1, StartColumn: 15, EndColumn: 47, Entropy: 4.4}, {root, current: true});
  assert.equal(now.commit, null);
  assert.equal(now.fingerprint, fingerprintSecret({rule: 'stripe-access-token', path: 'api/settings.py', lineHash: maskedLineHash(root, 'api/settings.py', 1, 15, 47)}));
  /* A different value on the same line is the same finding (the value is masked out of the hash). */
  const other = tree({'api/settings.py': `STRIPE_KEY = "${LIVE}zzzzzzzzzzzzzzzzzzzzzzzz"\n`});
  assert.equal(maskedLineHash(other, 'api/settings.py', 1, 15, 47), maskedLineHash(root, 'api/settings.py', 1, 15, 47));
});

test('the code engine’s output as SARIF: Relacel’s properties on every rule, relative paths, a rule-independent line hash, no code unless asked', () => {
  const out = sample('opengrep.json');
  const sarif = toSarif(out, {version: '2.1.0', packs: ['python'], root: ''});
  const run = sarif.runs[0];
  assert.equal(sarif.version, '2.1.0');
  assert.equal(run.tool.driver.name, 'Opengrep');
  assert.equal(run.results.length, out.results.length);
  const rule = run.tool.driver.rules.find((r) => r.id === 'relacel.python.sql-injection.formatted-query');
  assert.equal(rule.properties['relacel-class'], 'sql-injection');
  assert.equal(rule.properties['security-severity'], '8.0');
  assert.deepEqual(rule.properties.cwe, ['CWE-89']);
  const r = run.results[0];
  assert.match(r.partialFingerprints.primaryLocationLineHash, /^[0-9a-f]{16}:\d+$/);
  assert.equal(r.locations[0].physicalLocation.region.snippet, undefined, 'no code is sent by default');
  assert.ok(toSarif(out, {version: '2.1.0', packs: [], snippets: true}).runs[0].results[0].locations[0].physicalLocation.region.snippet.text);
  assert.equal(lineHash('  a   =  b '), lineHash('a = b'));
  assert.ok(packInfo('python').rules >= 15);
  assert.equal(packInfo('nope'), null);
});

test('container images in the dependency shape', () => {
  const out = imageAsOsv('ghcr.io/acme/site:1.2', {Results: [{Target: 'ghcr.io/acme/site:1.2 (debian 12.4)', Type: 'debian', Vulnerabilities: [{VulnerabilityID: 'CVE-2024-0001', PkgName: 'openssl', InstalledVersion: '3.0.11', FixedVersion: '3.0.13', Severity: 'HIGH', Title: 'Bad thing', CVSS: {nvd: {V3Score: 7.5}}}]}]});
  assert.equal(out[0].source.type, 'image');
  assert.equal(out[0].packages[0].package.name, 'openssl');
  assert.equal(out[0].packages[0].groups[0].max_severity, '7.5');
  assert.deepEqual(out[0].packages[0].vulnerabilities[0].fixed, ['3.0.13']);
});

const detected = {languages: [{id: 'python', name: 'Python', files: 1, bytes: 10, pack: 'python'}], infra: [], manifests: [{path: 'requirements.txt', ecosystem: 'pypi', readable: true, hint: null}], packs: ['python']};

test('the envelope: its schema, what each engine did, and which manifests were read', () => {
  const env = buildEnvelope({
    actionVersion: '1.0.0',
    commit: {sha: 'a'.repeat(40), ref: 'refs/heads/main', event: 'push', pullRequest: null, baseRef: null},
    repository: 'acme/site',
    startedAt: '2026-12-15T10:00:00.000Z',
    finishedAt: '2026-12-15T10:01:00.000Z',
    detected,
    engines: [{id: 'osv-scanner', version: '2.7.1', status: 'ok', reason: null, durationMs: 100}],
    history: null,
    sarif: [],
    osv: {results: [{source: {path: 'requirements.txt', type: 'lockfile'}, packages: []}]},
    secrets: [],
    secretsSetAside: [{fingerprint: 'f'.repeat(32), reason: 'publishable'}],
    devOnly: {},
  });
  assert.equal(env.schema, SCHEMA);
  assert.equal(env.manifests[0].read, true);
  assert.deepEqual(env.results.secretsSetAside, [{fingerprint: 'f'.repeat(32), reason: 'publishable'}], 'set-aside matches travel as fingerprints and reasons');
  const back = JSON.parse(gunzipSync(gzipEnvelope(env)).toString('utf8'));
  assert.deepEqual(back, env);
});

test('an envelope too large is cut from the least severe up, and says so', () => {
  const results = [];
  for (let i = 0; i < 6000; i++) results.push({ruleId: `r${i}`, level: i % 3 === 0 ? 'error' : i % 3 === 1 ? 'warning' : 'note', message: {text: `x${i} `.repeat(30) + randomBytes(48).toString('hex')}, locations: []});
  const env = buildEnvelope({actionVersion: '1', commit: {}, repository: null, startedAt: null, finishedAt: null, detected, engines: [], history: null, sarif: [{engine: 'opengrep', log: {runs: [{results}]}}], osv: {results: []}, secrets: [], devOnly: {}});
  fit(env, 120_000);
  assert.equal(env.truncated.sarif, true);
  const left = env.results.sarif[0].log.runs[0].results;
  assert.ok(left.length < 6000);
  assert.ok(left.every((r) => r.level !== 'note'), 'the least severe went first');
  assert.ok(gzipEnvelope(env).length <= 120_000 || left.every((r) => r.level === 'error'));
});

test('the report: the job summary, annotations, and the commit a pull request’s check belongs on', () => {
  const answer = {ok: true, data: {scope: 'change', url: 'https://www.relacel.com/app/queue/change?owner=acme&repo=site&number=12', gate: {result: 'fail', reasons: ['1 new finding at high or above on this change: SQL injection (api/db.py:14).'], counts: {new: {critical: 0, high: 1, medium: 0, low: 0, unknown: 0}}}, newFindings: [{title: 'SQL injection', severity: 'high', kind: 'sast', path: 'api/db.py', line: 14, engine: 'opengrep', rule: 'relacel.python.sql-injection.formatted-query'}]}};
  const md = summaryMarkdown({engines: [{id: 'opengrep', version: '2.1.0', status: 'ok', durationMs: 1200, packs: [{id: 'python'}]}, {id: 'gitleaks', version: '8.30.1', status: 'ok', durationMs: 900, setAside: {publishable: 3, generated: 2}}], detected: {...detected, languages: [...detected.languages, {id: 'lua', name: 'Lua', files: 1, bytes: 1, pack: null}]}, answer});
  assert.match(md, /Relacel security: Blocked/);
  assert.match(md, /Set aside \(not your code, or not a secret\): gitleaks: 3 publishable, 2 generated\./);
  assert.match(md, /No rule pack yet for: Lua/);
  assert.match(md, /Open in Relacel/);
  const [a] = annotationsOf(answer);
  assert.equal(a.annotation_level, 'failure');
  assert.equal(a.path, 'api/db.py');
  const dir = mkdtempSync(join(tmpdir(), 'relacel-ev-'));
  writeFileSync(join(dir, 'event.json'), JSON.stringify({pull_request: {number: 12, head: {sha: 'f'.repeat(40)}, base: {ref: 'main', sha: 'e'.repeat(40)}}, repository: {default_branch: 'main'}}));
  const c = commitOf({GITHUB_EVENT_PATH: join(dir, 'event.json'), GITHUB_SHA: 'd'.repeat(40), GITHUB_REF: 'refs/pull/12/merge', GITHUB_EVENT_NAME: 'pull_request'});
  assert.equal(c.sha, 'f'.repeat(40), 'the check goes on the pull request’s head, not the merge commit');
  assert.equal(c.pullRequest, 12);
});

test('rules/COVERAGE.md is current with the packs', async () => {
  const {coverageMarkdown} = await import('../scripts/coverage-table.mjs');
  assert.equal(readFileSync(join(ROOT, 'rules', 'COVERAGE.md'), 'utf8'), coverageMarkdown(), 'run node scripts/coverage-table.mjs');
});
