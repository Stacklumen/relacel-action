/*
 * THE RELACEL ACTION: scans the checkout with open-source engines in the
 * customer's own CI, sends the results to Relacel, and fails the job (and
 * marks the "Relacel security" check) when the repository's policy in
 * Relacel says the change is blocked.
 *
 *   1. what is here: languages, infrastructure, manifests (languages.mjs)
 *   2. the engines, downloaded at pinned versions and verified (install.mjs)
 *   3. dependencies, code, secrets and infrastructure, scanned (scanners/)
 *   4. one envelope, bounded (envelope.mjs), sent with an OIDC token (client.mjs)
 *   5. Relacel's gate, reported and enforced here (report.mjs)
 */
import {mkdirSync, readFileSync, writeFileSync} from 'node:fs';
import {join, dirname, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {input, bool, list, log, setOutput, since} from './util.mjs';
import {install, platformKey, LOCK} from './install.mjs';
import {detect, listFiles} from './languages.mjs';
import {scanSast} from './scanners/opengrep.mjs';
import {scanSca, devOnly} from './scanners/osv.mjs';
import {scanSecrets} from './scanners/gitleaks.mjs';
import {scanConfig, scanImages} from './scanners/trivy.mjs';
import {buildEnvelope, fit, gzipEnvelope} from './envelope.mjs';
import {DEFAULT_AUDIENCE, DEFAULT_URL, getState, upload} from './client.mjs';
import {annotate, commitOf, postCheck, writeSummary} from './report.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const VERSION = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')).version;
const ENGINES = ['osv-scanner', 'opengrep', 'gitleaks', 'trivy'];

async function timed(id, fn) {
  const t0 = performance.now();
  try {
    const r = await fn();
    return {...r, id, durationMs: since(t0)};
  } catch (e) {
    return {id, status: 'failed', reason: String(e?.message ?? e).slice(0, 500), durationMs: since(t0)};
  }
}

export async function main() {
  const root = resolve(input('path', process.env.GITHUB_WORKSPACE || process.cwd()));
  const baseUrl = input('relacel-url', DEFAULT_URL).replace(/\/+$/, '');
  const audience = input('audience', DEFAULT_AUDIENCE);
  const enabled = new Set(list(input('engines', ENGINES.join(','))).filter((e) => ENGINES.includes(e)));
  const send = bool(input('upload', 'true'));
  const failOn = input('fail-on', 'gate');
  const images = list(input('images', ''));
  const timeoutMs = Math.max(1, Number(input('engine-timeout-minutes', '20')) || 20) * 60_000;
  const historyInput = input('history', 'auto');
  const snippets = bool(input('include-snippets', 'false'));
  const extraConfigs = list(input('extra-rules', '')).map((p) => resolve(root, p));
  const exclude = list(input('paths-ignore', ''));
  const out = input('output-dir', join(process.env.RUNNER_TEMP || '/tmp', 'relacel'));
  mkdirSync(out, {recursive: true});

  if (!platformKey()) {
    log.error(`Relacel runs on Linux and macOS runners (x64 and arm64); this runner is ${process.platform}/${process.arch}.`);
    process.exitCode = 1;
    return;
  }

  const startedAt = new Date().toISOString();
  const commit = commitOf();
  log.group('What is in this repository');
  const files = await listFiles(root);
  const detected = await detect(root, {files});
  log.info(`Languages: ${detected.languages.map((l) => `${l.name} (${l.files})`).join(', ') || 'none'}`);
  log.info(`Infrastructure: ${detected.infra.map((i) => `${i.name} (${i.files})`).join(', ') || 'none'}`);
  log.info(`Manifests: ${detected.manifests.length}; rule packs: ${detected.packs.join(', ') || 'none'}`);
  log.end();

  /* The last commit whose history Relacel recorded, so the secrets history is read once. */
  const state = send && historyInput === 'auto' ? await getState({baseUrl, audience}).catch((e) => (log.warn(`Relacel: ${e.message}`), null)) : null;
  const history = historyInput === 'none' ? 'none' : historyInput === 'full' ? 'full' : state?.historyThrough ?? 'full';

  log.group('Installing the engines (pinned, verified)');
  const bins = {};
  await Promise.all(
    [...enabled].map(async (e) => {
      try {
        bins[e] = await install(e);
        if (!process.env[`RELACEL_ENGINE_${e.toUpperCase().replace(/-/g, '_')}`]) log.info(`${e} ${LOCK.engines[e].version}: SHA-256 verified`);
      } catch (err) {
        log.warn(`${e}: ${err.message}`);
      }
    }),
  );
  log.end();

  const ver = (e) => LOCK.engines[e].version;
  const skipped = (e, reason) => ({id: e, version: ver(e), status: 'skipped', reason, durationMs: 0});
  const missing = (e) => ({id: e, version: ver(e), status: 'failed', reason: 'The engine could not be installed.', durationMs: 0});

  log.group('Scanning');
  const [sca, sast, secrets, iac, img] = await Promise.all([
    !enabled.has('osv-scanner') ? null : bins['osv-scanner'] ? timed('osv-scanner', () => scanSca({bin: bins['osv-scanner'], root, timeoutMs})) : missing('osv-scanner'),
    !enabled.has('opengrep') ? null : bins.opengrep ? timed('opengrep', () => scanSast({bin: bins.opengrep, root, packs: detected.packs, extraConfigs, exclude, timeoutMs, snippets, version: ver('opengrep')})) : missing('opengrep'),
    !enabled.has('gitleaks') ? null : bins.gitleaks ? timed('gitleaks', () => scanSecrets({bin: bins.gitleaks, root, history, tracked: files, timeoutMs})) : missing('gitleaks'),
    !enabled.has('trivy') ? null : !detected.infra.length ? skipped('trivy', 'No infrastructure files here.') : bins.trivy ? timed('trivy', () => scanConfig({bin: bins.trivy, root, timeoutMs})) : missing('trivy'),
    enabled.has('trivy') && images.length && bins.trivy ? timed('trivy-image', () => scanImages({bin: bins.trivy, images, timeoutMs})) : null,
  ]);
  log.end();

  const engines = [];
  const add = (r, version) => r && engines.push({id: r.id, version, status: r.status, reason: r.reason ?? null, durationMs: r.durationMs ?? 0, ...(r.packs ? {packs: r.packs} : {}), ...(r.parseErrors ? {parseErrors: r.parseErrors} : {})});
  add(sca, ver('osv-scanner'));
  add(sast, ver('opengrep'));
  add(secrets, ver('gitleaks'));
  add(iac, ver('trivy'));
  if (img) engines.push({id: 'trivy-image', version: ver('trivy'), status: img.status, reason: img.reason ?? null, durationMs: img.durationMs ?? 0, images: images.length});

  const sarif = [];
  if (sast?.sarif) sarif.push({engine: 'opengrep', log: sast.sarif});
  if (iac?.sarif) sarif.push({engine: 'trivy', log: iac.sarif});
  const osv = {results: [...(sca?.osv?.results ?? []), ...(img?.osv?.results ?? [])]};

  const env = fit(
    buildEnvelope({
      actionVersion: VERSION,
      commit,
      repository: process.env.GITHUB_REPOSITORY ?? null,
      startedAt,
      finishedAt: new Date().toISOString(),
      detected,
      engines,
      history: secrets?.history ?? null,
      sarif,
      osv,
      secrets: secrets?.secrets ?? [],
      devOnly: devOnly(root, detected.manifests),
    }),
  );
  const envelopePath = join(out, 'envelope.json');
  writeFileSync(envelopePath, JSON.stringify(env));
  setOutput('envelope-path', envelopePath);

  /* Merged SARIF, for the customer's own upload to GitHub code scanning if they want it. */
  const sarifPath = input('sarif-output', '');
  if (sarifPath) {
    const merged = {$schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0', runs: sarif.flatMap((s) => s.log.runs ?? [])};
    writeFileSync(resolve(root, sarifPath), JSON.stringify(merged));
    setOutput('sarif-path', resolve(root, sarifPath));
  }

  let answer = null;
  if (send) {
    log.group('Sending the results to Relacel');
    answer = await upload({baseUrl, audience, gz: gzipEnvelope(env)}).catch((e) => ({ok: false, error: {code: 'unavailable', message: `Relacel could not be reached: ${e.message}`}}));
    if (answer.ok) log.info(`Relacel recorded run ${answer.data.runId}: ${answer.data.gate.result}`);
    else log.warn(`Relacel: ${answer.error.message}`);
    log.end();
  }

  writeSummary({engines, detected, answer, envelopePath});
  annotate(answer);
  if (bool(input('check-run', 'true'))) {
    const note = await postCheck({token: input('github-token', process.env.GITHUB_TOKEN ?? ''), commit, answer});
    if (note) log.notice(note);
  }

  const gate = answer?.ok ? answer.data.gate.result : 'unknown';
  setOutput('gate', gate);
  setOutput('new-findings', answer?.ok ? Object.values(answer.data.gate.counts?.new ?? {}).reduce((a, b) => a + b, 0) : '');
  setOutput('url', answer?.ok ? answer.data.url ?? '' : '');

  const failedEngines = engines.filter((e) => e.status === 'failed');
  if (failedEngines.length) log.warn(`Did not finish: ${failedEngines.map((e) => `${e.id} (${e.reason})`).join('; ')}`);
  if (failOn !== 'never' && gate === 'fail') {
    log.error(`Relacel security blocked this ${answer.data.scope === 'change' ? 'change' : 'commit'}: ${answer.data.gate.reasons.join(' ')}`);
    process.exitCode = 1;
  } else if (failOn === 'upload-error' && send && !answer?.ok) {
    log.error(`The results could not be sent to Relacel: ${answer?.error?.message ?? 'unknown error'}`);
    process.exitCode = 1;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((e) => {
    log.error(`Relacel: ${e?.stack ?? e}`);
    process.exitCode = 1;
  });
}
