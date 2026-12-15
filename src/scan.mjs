/*
 * ONE SCAN, wherever it runs: the steps both the Action (main.mjs, in the
 * customer's CI) and Relacel's own hosted runner (hosted.mjs, in a sandbox
 * Relacel starts) take, so the two produce the same envelope from the same
 * engines, rule packs and commands.
 *
 *   1. what is here: languages, infrastructure, manifests (languages.mjs),
 *      and which paths are generated, tests or ignored (paths.mjs and the
 *      repository's optional .relacel.yml)
 *   2. the engines, downloaded at pinned versions and verified (install.mjs)
 *   3. dependencies, code, secrets and infrastructure, scanned (scanners/);
 *      what is not the repository's own code, or not a secret, is set aside
 *      and counted, never sent as a finding
 *   4. one envelope, bounded (envelope.mjs)
 *
 * Sending it, and what happens to the answer, is the caller's.
 */
import {log, since} from './util.mjs';
import {install, LOCK} from './install.mjs';
import {detect, listFiles} from './languages.mjs';
import {scanSast} from './scanners/opengrep.mjs';
import {scanSca, devOnly} from './scanners/osv.mjs';
import {scanSecrets} from './scanners/gitleaks.mjs';
import {scanConfig, scanImages} from './scanners/trivy.mjs';
import {buildEnvelope, fit} from './envelope.mjs';
import {codeExcludes, pathRules, repoConfig} from './paths.mjs';

export const ENGINES = ['osv-scanner', 'opengrep', 'gitleaks', 'trivy'];

async function timed(id, fn) {
  const t0 = performance.now();
  try {
    const r = await fn();
    return {...r, id, durationMs: since(t0)};
  } catch (e) {
    return {id, status: 'failed', reason: String(e?.message ?? e).slice(0, 500), durationMs: since(t0)};
  }
}

/**
 * Scan `root` and build the envelope.
 *
 *   history   'full', 'none', or the commit to read the history after
 *   deepen    deepen a shallow checkout for the history (the Action, on
 *             GitHub's runner); off where the checkout is bounded on purpose
 *   shallowNote  what to say when the checkout is shallow and not deepened
 *
 * Resolves with the envelope (bounded), the engines as reported, the SARIF
 * logs and what was detected. Never throws for an engine: a failed engine
 * is reported in `engines`.
 */
export async function scan({
  root,
  enabled = new Set(ENGINES),
  history = 'full',
  deepen = true,
  shallowNote = null,
  images = [],
  timeoutMs = 20 * 60_000,
  snippets = false,
  extraConfigs = [],
  exclude = [],
  commit,
  repository = null,
  version,
  quiet = false,
}) {
  const say = quiet ? {info() {}, warn() {}, group() {}, end() {}} : log;
  const startedAt = new Date().toISOString();
  say.group('What is in this repository');
  const files = await listFiles(root);
  const detected = await detect(root, {files});
  const config = repoConfig(root, {extraIgnore: exclude});
  const paths = pathRules(root, config);
  say.info(`Languages: ${detected.languages.map((l) => `${l.name} (${l.files})`).join(', ') || 'none'}`);
  say.info(`Infrastructure: ${detected.infra.map((i) => `${i.name} (${i.files})`).join(', ') || 'none'}`);
  say.info(`Manifests: ${detected.manifests.length}; rule packs: ${detected.packs.join(', ') || 'none'}`);
  if (config.ignore.length || config.include.length || config.tests === 'scan') say.info(`Paths: ${config.ignore.length} ignored, ${config.include.length} included${config.tests === 'scan' ? ', test files scanned' : ''}`);
  say.end();

  say.group('Installing the engines (pinned, verified)');
  const bins = {};
  await Promise.all(
    [...enabled].map(async (e) => {
      try {
        bins[e] = await install(e);
        if (!process.env[`RELACEL_ENGINE_${e.toUpperCase().replace(/-/g, '_')}`]) say.info(`${e} ${LOCK.engines[e].version}: SHA-256 verified`);
      } catch (err) {
        say.warn(`${e}: ${err.message}`);
      }
    }),
  );
  say.end();

  const ver = (e) => LOCK.engines[e].version;
  const skipped = (e, reason) => ({id: e, version: ver(e), status: 'skipped', reason, durationMs: 0});
  const missing = (e) => ({id: e, version: ver(e), status: 'failed', reason: 'The engine could not be installed.', durationMs: 0});

  say.group('Scanning');
  const [sca, sast, secrets, iac, img] = await Promise.all([
    !enabled.has('osv-scanner') ? null : bins['osv-scanner'] ? timed('osv-scanner', () => scanSca({bin: bins['osv-scanner'], root, timeoutMs, ignored: paths.ignored})) : missing('osv-scanner'),
    !enabled.has('opengrep') ? null : bins.opengrep ? timed('opengrep', () => scanSast({bin: bins.opengrep, root, packs: detected.packs, extraConfigs, exclude: codeExcludes(config), skip: paths.skipCode, timeoutMs, snippets, version: ver('opengrep')})) : missing('opengrep'),
    !enabled.has('gitleaks') ? null : bins.gitleaks ? timed('gitleaks', () => scanSecrets({bin: bins.gitleaks, root, history, tracked: files, timeoutMs, deepen, shallowNote, paths})) : missing('gitleaks'),
    !enabled.has('trivy') ? null : !detected.infra.length ? skipped('trivy', 'No infrastructure files here.') : bins.trivy ? timed('trivy', () => scanConfig({bin: bins.trivy, root, timeoutMs, skip: paths.skipCode})) : missing('trivy'),
    enabled.has('trivy') && images.length && bins.trivy ? timed('trivy-image', () => scanImages({bin: bins.trivy, images, timeoutMs})) : null,
  ]);
  say.end();

  const engines = [];
  /* What each engine set aside, by reason (generated, test, ignored, publishable ...): counts only. */
  const asideOf = (r) => {
    const c = r?.setAsideCounts ?? r?.setAside;
    return c && !Array.isArray(c) && Object.keys(c).length ? {setAside: c} : {};
  };
  const add = (r, v) => r && engines.push({id: r.id, version: v, status: r.status, reason: r.reason ?? null, durationMs: r.durationMs ?? 0, ...(r.packs ? {packs: r.packs} : {}), ...(r.parseErrors ? {parseErrors: r.parseErrors} : {}), ...asideOf(r)});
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
      actionVersion: version,
      commit,
      repository,
      startedAt,
      finishedAt: new Date().toISOString(),
      detected,
      engines,
      history: secrets?.history ?? null,
      sarif,
      osv,
      secrets: secrets?.secrets ?? [],
      secretsSetAside: secrets?.setAside ?? [],
      devOnly: devOnly(root, detected.manifests),
    }),
  );
  return {env, engines, sarif, detected};
}
