/*
 * Is it a secret? (secret-values.mjs, and the secrets scanner around it.)
 *
 * Every key-shaped value here is put together at run time from random
 * characters and split prefixes, so no file in this public repository holds
 * anything a scanner, or a person, would take for a key.
 *
 * The last test runs the real secrets engine over a repository made in a
 * temporary folder (GITLEAKS=/path, or gitleaks on PATH); without it that
 * test is skipped, loudly.
 */
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {existsSync, mkdtempSync, mkdirSync, writeFileSync} from 'node:fs';
import {join, dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {randomBytes} from 'node:crypto';
import {isObjectKey, isPlaceholder, isPresigned, judgeSecret, keyNameOf, modeOf, valueOf} from '../src/secret-values.mjs';
import {scanSecrets, blobsAt, judgeFinding} from '../src/scanners/gitleaks.mjs';
import {pathRules, repoConfig} from '../src/paths.mjs';

const ALNUM = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789';
const rand = (n, set = ALNUM) => Array.from(randomBytes(n), (b) => set[b % set.length]).join('');
/* The end-to-end test needs values the engine always flags (a random one can hold a word on its stop list), so its are
   drawn from a seeded generator: the same every run, and still nothing key-shaped in this file. */
function seeded(seed) {
  let a = seed >>> 0;
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  return {
    rand: (n, set = ALNUM) => Array.from({length: n}, () => set[Math.floor(next() * set.length)]).join(''),
    hex: (n) => Array.from({length: n}, () => '0123456789abcdef'[Math.floor(next() * 16)]).join(''),
  };
}
const hex = (n) => randomBytes(Math.ceil(n / 2)).toString('hex').slice(0, n);
const b64url = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
/* Prefixes, joined at run time. */
const P = {
  stripeSecret: (mode) => ['sk', mode, ''].join('_'),
  stripeRestricted: (mode) => ['rk', mode, ''].join('_'),
  publishable: (mode) => ['pk', mode, ''].join('_'),
  google: ['AI', 'za'].join(''),
  awsId: ['AK', 'IA'].join(''),
  consent: (kind) => ['slc', kind, ''].join('_'),
  pem: (kind) => ['-----BEGIN', kind, 'KEY-----'].join(' '),
  pemEnd: (kind) => ['-----END', kind, 'KEY-----'].join(' '),
};
const jwt = (payload) => [b64url({alg: 'HS256', typ: 'JWT'}), b64url(payload), rand(43, `${ALNUM}-_`)].join('.');

test('publishable by design: pk_ keys, the anon JWT, a Firebase web key in its config, site keys and public keys', () => {
  const pk = `${P.publishable('live')}${rand(40)}`;
  assert.equal(judgeSecret({rule: 'generic-api-key', value: pk, keyName: 'publishableKey'}).aside, 'publishable');
  assert.equal(judgeSecret({rule: 'generic-api-key', value: `${P.publishable('test')}${rand(30)}`, keyName: 'STRIPE_PUBLISHABLE_KEY'}).aside, 'publishable');
  const anon = jwt({iss: 'supabase', ref: rand(20), role: 'anon', iat: 1700000000, exp: 2000000000});
  assert.equal(judgeSecret({rule: 'jwt', value: anon}).aside, 'publishable');
  const service = jwt({iss: 'supabase', ref: rand(20), role: 'service_role', iat: 1700000000, exp: 2000000000});
  assert.equal(judgeSecret({rule: 'jwt', value: service}).aside, null, 'the service role key is a secret');

  const firebase = `${P.google}${rand(35, `${ALNUM}-_`)}`;
  assert.equal(judgeSecret({rule: 'gcp-api-key', value: firebase, keyName: 'apiKey', context: `const firebaseConfig = {apiKey: "...", authDomain: "acme.firebaseapp.com"}`}).aside, 'publishable');
  assert.equal(judgeSecret({rule: 'gcp-api-key', value: firebase, keyName: 'GOOGLE_API_KEY', context: 'const key = process.env.X'}).aside, null, 'a Google key outside a Firebase config is reported');

  assert.equal(judgeSecret({rule: 'generic-api-key', value: rand(40), keyName: 'data-sitekey'}).aside, 'publishable');
  assert.equal(judgeSecret({rule: 'generic-api-key', value: rand(64), keyName: 'VAPID_PUBLIC_KEY'}).aside, 'publishable');
  assert.equal(judgeSecret({rule: 'generic-api-key', value: `${P.stripeSecret('live')}${rand(24)}`, keyName: 'publicKey'}).aside, null, 'a secret format under a "public" name is still a secret');

  assert.equal(judgeSecret({rule: 'generic-api-key', value: `${P.consent('pub')}${rand(24)}`, keyName: 'data-key'}).aside, 'publishable', 'a Relacel Consent site key is meant for the page');
  assert.equal(judgeSecret({rule: 'generic-api-key', value: `${P.consent('sec')}${rand(32)}`, keyName: 'publicKey'}).aside, null, 'its secret key is not, whatever it is named');
});

test('an object\u2019s key names an entry: an option id mapped to its label is not a credential', () => {
  const id = hex(32);
  const map = `const SOURCE_LABELS = {\n  '${hex(32)}': 'Facebook',\n  '${id}': 'Yelp',\n};`;
  assert.equal(isObjectKey(id, map), true);
  assert.equal(isObjectKey(id, `${id}: Yelp`), true, 'a YAML key too');
  assert.equal(isObjectKey(id, `facebook_secret: '${id}'`), false, 'a value after its name is not a key');
  assert.equal(isObjectKey(id, `https://cdn.example.com/${id}:443`), false);
  assert.equal(judgeSecret({rule: 'facebook-secret', value: id, keyName: 'Facebook', context: map}).aside, 'identifier');
  assert.equal(judgeSecret({rule: 'facebook-secret', value: id, keyName: 'facebook_secret', context: `facebook_secret = '${id}'`}).aside, null);
  const sk = `${P.stripeSecret('live')}${rand(24)}`;
  assert.equal(judgeSecret({rule: 'stripe-access-token', value: sk, context: `{'${sk}': 'live'}`}).aside, null, 'a secret format is reported even as a key');

  /* The engine's match ran from 'Facebook' on one line to the next line's id: the id is what is judged, not both lines. */
  const text = map.split('\n').slice(1, 3).join('\n');
  const f = {RuleID: 'facebook-secret', StartLine: 1, EndLine: 2, Match: "Facebook',\n  'REDACTED", StartColumn: 39, EndColumn: 36};
  assert.equal(judgeFinding(f, {text, path: 'src/labels.ts', pathKind: null}).aside, 'identifier');
  const block = `${P.pem('PRIVATE')}\n${randomBytes(600).toString('base64').match(/.{1,64}/g).join('\n')}\n${P.pemEnd('PRIVATE')}`;
  const lines = block.split('\n').length;
  assert.equal(judgeFinding({RuleID: 'private-key', StartLine: 1, EndLine: lines, Match: 'REDACTED', StartColumn: 1, EndColumn: 30}, {text: block, path: 'k.pem', pathKind: null}).aside, null, 'a key block is still judged whole');
});

test('digests, UUIDs and ids: not secrets for an entropy guess, unless the name says secret, token, password or api key', () => {
  assert.equal(judgeSecret({rule: 'generic-api-key', value: hex(64), keyName: 'fileHash'}).aside, 'digest');
  assert.equal(judgeSecret({rule: 'generic-api-key', value: hex(40), keyName: 'key'}).aside, 'digest');
  assert.equal(judgeSecret({rule: 'generic-api-key', value: crypto.randomUUID(), keyName: 'requestKey'}).aside, 'digest');
  assert.equal(judgeSecret({rule: 'generic-api-key', value: `sha384-${randomBytes(48).toString('base64')}`, keyName: 'integrity'}).aside, 'digest');
  assert.equal(judgeSecret({rule: 'generic-api-key', value: hex(64), keyName: 'WEBHOOK_SECRET'}).aside, null);
  assert.equal(judgeSecret({rule: 'generic-api-key', value: hex(32), keyName: 'apiKey'}).aside, null, 'many real api keys are 32 hex characters');
  assert.equal(judgeSecret({rule: 'generic-api-key', value: hex(64), keyName: 'session_token'}).aside, null);
  assert.equal(judgeSecret({rule: 'discord-api-token', value: hex(64), keyName: 'discord_token'}).aside, null, 'only an entropy guess is set aside for its shape');

  assert.equal(judgeSecret({rule: 'generic-api-key', value: rand(22, `${ALNUM}-_`), keyName: 'request_key'}).aside, 'identifier');
  assert.equal(judgeSecret({rule: 'generic-api-key', value: rand(22), keyName: 'cacheKey'}).aside, 'identifier');
  assert.equal(judgeSecret({rule: 'generic-api-key', value: rand(40), keyName: 'API_SECRET'}).aside, null, 'a random value under a secret name is reported');
});

test('placeholders: xxxx, <your-key>, ${KEY}, "...", sequences, a truncated JWT, an empty key block, jwt.io’s sample', () => {
  assert.equal(judgeSecret({rule: 'stripe-access-token', value: `${P.stripeSecret('test')}${'x'.repeat(24)}`}).aside, 'placeholder');
  assert.equal(judgeSecret({rule: 'generic-api-key', value: 'your-api-key-goes-here', keyName: 'API_KEY'}).aside, 'placeholder');
  assert.equal(judgeSecret({rule: 'generic-api-key', value: '0123456789abcdef0123456789abcdef', keyName: 'PREVIEW_SECRET'}).aside, 'placeholder');
  assert.equal(judgeSecret({rule: 'generic-api-key', value: 'eyJhbGciOiJIUzI1NiIs...', keyName: 'token'}).aside, 'placeholder');
  assert.equal(judgeSecret({rule: 'jwt', value: jwt({sub: '1234567890', name: 'John Doe', iat: 1516239022})}).aside, 'placeholder');
  assert.equal(judgeSecret({rule: 'private-key', value: `${P.pem('PRIVATE')}\n...\n${P.pemEnd('PRIVATE')}`}).aside, 'placeholder');
  const body = randomBytes(600).toString('base64').match(/.{1,64}/g).join('\n');
  assert.equal(judgeSecret({rule: 'private-key', value: `${P.pem('PRIVATE')}\n${body}\n${P.pemEnd('PRIVATE')}`}).aside, null);
  assert.equal(isPlaceholder(rand(32)), false);
  assert.equal(isPlaceholder('test-secret-001'), true);
});

test('a capture that is the file\u2019s own syntax is not a value; a password with spaces still is', () => {
  assert.equal(judgeSecret({rule: 'kubernetes-secret-yaml', value: 'pattern-not:', keyName: 'stringData'}).aside, 'placeholder', 'a bare YAML key');
  assert.equal(judgeSecret({rule: 'kubernetes-secret-yaml', value: 'pattern-not: "stringData', keyName: 'stringData'}).aside, 'placeholder');
  assert.equal(judgeSecret({rule: 'generic-api-key', value: 'correct horse battery staple', keyName: 'password'}).aside, null);
  assert.equal(judgeSecret({rule: 'kubernetes-secret-yaml', value: rand(40)}).aside, null);
});

test('pre-signed uploads: the access key id inside a policy or URL is public by design', () => {
  const id = `${P.awsId}${rand(16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567')}`;
  const policy = JSON.stringify({expiration: '2026-12-01T00:00:00Z', conditions: [{bucket: 'uploads'}, {'X-Amz-Credential': `${id}/20261201/us-east-1/s3/aws4_request`}, {key: `images/${hex(24)}/a.webp`}]});
  assert.equal(isPresigned(policy), true);
  assert.equal(judgeSecret({rule: 'aws-access-token', value: id, context: policy}).aside, 'presigned');
  assert.equal(judgeSecret({rule: 'aws-access-token', value: id, context: `AWS_ACCESS_KEY_ID=${id}`}).aside, null, 'an id next to its secret is reported');
});

test('generated output: an entropy guess is set aside, a provider-format key is still reported, with its mode', () => {
  assert.equal(judgeSecret({rule: 'generic-api-key', value: rand(40), keyName: 'apiKey', pathKind: 'generated'}).aside, 'generated');
  const live = judgeSecret({rule: 'stripe-access-token', value: `${P.stripeSecret('live')}${rand(24)}`, pathKind: 'generated'});
  assert.deepEqual(live, {aside: null, mode: 'live'});
  assert.equal(judgeSecret({rule: 'generic-api-key', value: rand(40), keyName: 'apiKey', pathKind: 'test'}).aside, null, 'test files are reported (Relacel marks them)');
  assert.equal(modeOf(`${P.stripeRestricted('test')}${rand(24)}`), 'test');
  assert.equal(modeOf(rand(24)), null);
});

test('the value is read from the line by the redacted match, even past wide characters, and from inside an encoded run', () => {
  const v = rand(32);
  const line = `const label = "Café — \u{1F600}"; export const API_TOKEN = '${v}';`;
  assert.equal(keyNameOf("API_TOKEN = 'REDACTED'"), 'API_TOKEN');
  assert.equal(keyNameOf('"publishableKey":"REDACTED"'), 'publishableKey');
  assert.equal(keyNameOf('key","REDACTED'), 'key');
  assert.equal(valueOf({line, match: "API_TOKEN = 'REDACTED'", startColumn: 60, endColumn: 90}).value, v);
  const blob = Buffer.from(JSON.stringify({conditions: [['starts-with', '$key', `uploads/${hex(16)}`]], 'X-Amz-Signature': hex(64)})).toString('base64');
  const r = valueOf({line: `img—x.webp\t${blob}`, match: 'key","REDACTED', startColumn: 1, endColumn: 10, decoded: 'base64'});
  assert.match(r.value, /^uploads\/[0-9a-f]{16}$/);
  assert.equal(isPresigned(r.context), false, 'a signature alone is not a pre-signed form');
});

function findGitleaks() {
  if (process.env.GITLEAKS && existsSync(process.env.GITLEAKS)) return process.env.GITLEAKS;
  try {
    return execFileSync('sh', ['-c', 'command -v gitleaks'], {encoding: 'utf8'}).trim() || null;
  } catch {
    return null;
  }
}
const GITLEAKS = findGitleaks();

test('the secrets engine end to end: what is kept, what is set aside and why, and never a value', {skip: GITLEAKS ? false : 'gitleaks is not installed (set GITLEAKS)'}, async () => {
  const {rand, hex} = seeded(20261215);
  const root = mkdtempSync(join(tmpdir(), 'relacel-secrets-'));
  const put = (p, text) => {
    mkdirSync(join(root, dirname(p)), {recursive: true});
    writeFileSync(join(root, p), text);
  };
  const git = (...a) => execFileSync('git', a, {cwd: root, stdio: 'ignore', env: {...process.env, GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.invalid', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@example.invalid'}});
  const live = `${P.stripeSecret('live')}${rand(32)}`;
  const gone = rand(36);
  const values = [live, gone];
  git('init', '-q', '-b', 'main');
  put('src/old.ts', `export const SERVICE_API_SECRET = '${gone}';\n`);
  git('add', '.');
  git('commit', '-q', '-m', 'one');
  put('src/old.ts', 'export const SERVICE_API_SECRET = process.env.SERVICE_API_SECRET;\n');
  put('src/server.ts', `export const stripe = '${live}';\n`);
  put('src/server.test.ts', `const fixtureKey = '${live}';\n`);
  put('src/client.ts', `export const clerk = {publishableKey: "${P.publishable('live')}${rand(40)}"};\n`);
  put('dist/bundle.js', `var cfg={apiKey:"${rand(40)}"};\n`);
  put('.baselumen-sync.json', `${JSON.stringify({files: Object.fromEntries(Array.from({length: 30}, (_, i) => [`src/token-${i}.ts`, hex(64)]))}, null, 2)}\n`);
  put('docs/setup.md', `Set STRIPE_SECRET_KEY to ${P.stripeSecret('test')}${'x'.repeat(24)} in .env\n`);
  git('add', '.');
  git('commit', '-q', '-m', 'two');
  const files = execFileSync('git', ['ls-files'], {cwd: root, encoding: 'utf8'}).split('\n').filter(Boolean);
  const paths = pathRules(root, repoConfig(root));
  const r = await scanSecrets({bin: GITLEAKS, root, history: 'full', tracked: files, timeoutMs: 120_000, deepen: false, paths});
  assert.equal(r.status, 'ok');
  const kept = r.secrets.map((s) => `${s.path}${s.current ? '' : ' (history)'}`).sort();
  assert.ok(kept.includes('src/server.ts'), `the live key in the code is kept: ${kept}`);
  assert.ok(kept.includes('src/server.test.ts'), 'a key in a test file is kept (Relacel marks it)');
  assert.ok(kept.includes('src/old.ts (history)'), 'a secret only in the history is kept');
  assert.equal(r.secrets.find((s) => s.path === 'src/server.ts').mode, 'live');
  for (const p of ['src/client.ts', 'dist/bundle.js', '.baselumen-sync.json', 'docs/setup.md']) assert.ok(!kept.some((k) => k.startsWith(p)), `${p} is set aside`);
  assert.ok(r.setAside.length >= 3, JSON.stringify(r.setAsideCounts));
  assert.ok(r.setAside.every((a) => /^[0-9a-f]{32}$/.test(a.fingerprint) && typeof a.reason === 'string'));
  assert.ok((r.setAsideCounts.publishable ?? 0) >= 1, JSON.stringify(r.setAsideCounts));
  assert.ok((r.setAsideCounts.generated ?? 0) >= 1, JSON.stringify(r.setAsideCounts));
  const said = JSON.stringify(r);
  for (const v of values) assert.ok(!said.includes(v), 'no value in what the scanner answers');

  const blobs = await blobsAt(root, ['HEAD:src/old.ts', 'HEAD:nope.ts']);
  assert.match(blobs.get('HEAD:src/old.ts'), /process\.env/);
  assert.equal(blobs.get('HEAD:nope.ts'), null);
});
