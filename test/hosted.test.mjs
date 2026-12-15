/*
 * Relacel's own runner (hosted.mjs): the config it takes, and the envelope
 * it writes, from the same scan the Action runs (scan.mjs). No engines are
 * downloaded here: the scan runs with none, which still detects, bounds and
 * writes the envelope.
 */
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, mkdirSync, writeFileSync, readFileSync} from 'node:fs';
import {join, dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {gunzipSync} from 'node:zlib';
import {execFileSync} from 'node:child_process';
import {readConfig, hosted} from '../src/hosted.mjs';
import {ENGINES} from '../src/scan.mjs';
import {SCHEMA} from '../src/envelope.mjs';

function repo(files) {
  const root = mkdtempSync(join(tmpdir(), 'relacel-hosted-'));
  for (const [p, text] of Object.entries(files)) {
    mkdirSync(join(root, dirname(p)), {recursive: true});
    writeFileSync(join(root, p), text);
  }
  const git = (...a) => execFileSync('git', a, {cwd: root, stdio: 'ignore', env: {...process.env, GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.invalid', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@example.invalid'}});
  git('init', '-q', '-b', 'main');
  git('add', '.');
  git('commit', '-q', '-m', 'one');
  return root;
}

test('the config: root and out required, history only full, none or a commit, engines only known ones, a bounded timeout', () => {
  assert.throws(() => readConfig({}), /root and out/);
  const c = readConfig({root: '/w/repo', out: '/w/out', history: 'HEAD~1; rm -rf /', engines: ['gitleaks', 'nope'], timeoutMinutes: 900, commit: {sha: 'a'.repeat(40), ref: 'refs/heads/main'}});
  assert.equal(c.history, 'full');
  assert.deepEqual(c.engines, ['gitleaks']);
  assert.equal(c.timeoutMs, 60 * 60_000);
  assert.equal(c.commit.event, 'relacel');
  assert.equal(c.commit.pullRequest, null);
  assert.equal(readConfig({root: 'r', out: 'o', history: 'b'.repeat(40)}).history, 'b'.repeat(40));
  assert.equal(readConfig({root: 'r', out: 'o', history: 'none'}).history, 'none');
  assert.deepEqual(readConfig({root: 'r', out: 'o'}).engines, ENGINES);
});

test('a hosted scan writes the same envelope schema, gzip-compressed, and answers counts only', async () => {
  const root = repo({'web/app.ts': 'export const a = 1;\n', 'web/package.json': '{}', 'web/package-lock.json': '{"packages":{}}', 'main.tf': 'resource "x" "y" {}\n'});
  const out = mkdtempSync(join(tmpdir(), 'relacel-hosted-out-'));
  const sha = execFileSync('git', ['rev-parse', 'HEAD'], {cwd: root}).toString().trim();
  const r = await hosted({root, out, repository: 'acme/site', commit: {sha, ref: 'refs/heads/main', event: 'relacel'}, engines: []});
  assert.equal(r.ok, true);
  assert.ok(r.bytes > 0);
  assert.deepEqual(Object.keys(r).sort(), ['bytes', 'engines', 'languages', 'manifests', 'ok', 'truncated', 'version']);
  const env = JSON.parse(gunzipSync(readFileSync(join(out, 'envelope.json.gz'))).toString('utf8'));
  assert.equal(env.schema, SCHEMA);
  assert.equal(env.repository.fullName, 'acme/site');
  assert.equal(env.commit.sha, sha);
  assert.equal(env.commit.event, 'relacel');
  assert.deepEqual(env.languages.map((l) => l.id), ['typescript']);
  assert.deepEqual(env.infra.map((i) => i.id), ['terraform']);
  assert.ok(env.manifests.some((m) => m.path === 'web/package-lock.json'));
  assert.deepEqual(env.engines, []);
  assert.equal(env.history, null);
  assert.ok(!JSON.stringify(r).includes('web/'), 'the answer names no path');
});
