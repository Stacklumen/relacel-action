/*
 * THE RELACEL ACTION: scans the checkout with open-source engines in the
 * customer's own CI, sends the results to Relacel, and fails the job (and
 * marks the "Relacel security" check) when the repository's policy in
 * Relacel says the change is blocked.
 *
 *   1. the scan (scan.mjs): what is here, the engines at pinned versions,
 *      verified, and one bounded envelope; the same steps Relacel's own
 *      hosted runner takes (hosted.mjs)
 *   2. the envelope, sent with an OIDC token (client.mjs)
 *   3. Relacel's gate, reported and enforced here (report.mjs)
 */
import {mkdirSync, readFileSync, writeFileSync} from 'node:fs';
import {join, dirname, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {input, bool, list, log, setOutput} from './util.mjs';
import {platformKey} from './install.mjs';
import {scan, ENGINES} from './scan.mjs';
import {gzipEnvelope} from './envelope.mjs';
import {DEFAULT_AUDIENCE, DEFAULT_URL, getState, upload} from './client.mjs';
import {annotate, commitOf, postCheck, writeSummary} from './report.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const VERSION = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')).version;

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

  const commit = commitOf();

  /* The last commit whose history Relacel recorded, so the secrets history is read once. */
  const state = send && historyInput === 'auto' ? await getState({baseUrl, audience}).catch((e) => (log.warn(`Relacel: ${e.message}`), null)) : null;
  const history = historyInput === 'none' ? 'none' : historyInput === 'full' ? 'full' : state?.historyThrough ?? 'full';

  const {env, engines, sarif, detected} = await scan({
    root,
    enabled,
    history,
    images,
    timeoutMs,
    snippets,
    extraConfigs,
    exclude,
    commit,
    repository: process.env.GITHUB_REPOSITORY ?? null,
    version: VERSION,
  });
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
