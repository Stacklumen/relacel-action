/*
 * SECRETS: Gitleaks, language-agnostic, always with --redact=100, so no
 * secret value is ever written, printed or sent.
 *
 *   the files   `gitleaks dir` over the checkout, kept to tracked files:
 *               the secrets in the code as it is now.
 *   the history `gitleaks git` over the commits: every commit on the first
 *               run (the checkout is deepened when it is shallow), then only
 *               the commits since the last scan Relacel recorded. A secret
 *               removed from the files is still in the history, and still
 *               needs rotating. Relacel's hosted runner fetches a bounded
 *               history itself and asks for no deepening (deepen: false); the
 *               note it passes says how far back that reaches.
 *
 * What is sent per secret: its rule, file, line, the commit that added it
 * (history only), its entropy, and a fingerprint. The author, email and
 * commit message are dropped. The fingerprint of a secret in the files is a
 * hash of its line with the secret's span masked, so it is stable across
 * runs and says nothing about the value.
 */
import {readFileSync, mkdtempSync, rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {run, sha256, clip, parseJson} from '../util.mjs';

/** The line with the secret's columns masked, hashed. Null when the file or line cannot be read. */
export function maskedLineHash(root, path, line, startCol, endCol) {
  let text;
  try {
    text = readFileSync(join(root, path), 'utf8').split('\n')[line - 1];
  } catch {
    return null;
  }
  if (text === undefined) return null;
  const s = Math.max(0, (startCol ?? 1) - 1);
  const e = Math.max(s, endCol ?? text.length);
  const masked = `${text.slice(0, s)}${'*'.repeat(Math.min(8, e - s))}${text.slice(e)}`.replace(/\s+/g, ' ').trim();
  return sha256(masked).slice(0, 16);
}

export const fingerprintSecret = ({rule, path, lineHash, commit}) => sha256(`secret|${rule}|${path}|${lineHash ? `line:${lineHash}` : `commit:${commit ?? ''}`}`).slice(0, 32);

/** One redacted finding, as sent. */
export function secretOf(f, {root, current}) {
  const rule = String(f.RuleID ?? 'secret');
  const path = String(f.File ?? '').replace(/^\.\//, '');
  const lineHash = current ? maskedLineHash(root, path, f.StartLine, f.StartColumn, f.EndColumn) : null;
  const commit = current ? null : (f.Commit || null);
  return {
    rule,
    description: clip(f.Description ?? rule, 300),
    path,
    line: Number(f.StartLine) || null,
    commit,
    date: current ? null : (f.Date || null),
    entropy: typeof f.Entropy === 'number' ? Math.round(f.Entropy * 100) / 100 : null,
    current,
    fingerprint: fingerprintSecret({rule, path, lineHash, commit}),
  };
}

async function leaks(bin, args, cwd, timeoutMs) {
  const dir = mkdtempSync(join(tmpdir(), 'relacel-gl-'));
  const report = join(dir, 'report.json');
  try {
    const res = await run(bin, [...args, '--redact=100', '--report-format', 'json', '--report-path', report, '--no-banner', '--exit-code', '0', '--log-level', 'error'], {cwd, timeoutMs});
    let out = null;
    try {
      out = parseJson(readFileSync(report, 'utf8'));
    } catch {
      /* No report written: a failure, said below. */
    }
    return {code: res.code, out, stderr: res.stderr, timedOut: res.timedOut};
  } finally {
    rmSync(dir, {recursive: true, force: true});
  }
}

async function git(args, cwd) {
  return run('git', args, {cwd, timeoutMs: 10 * 60_000});
}

/**
 * Scan. `history`: 'full', 'none', or a commit to scan after ('<sha>': the
 * last one Relacel recorded). `deepen`: fetch the rest of a shallow
 * checkout's history first (the Action's default); off, a shallow checkout
 * is read as it is and `shallowNote` says so. Resolves with the secrets and
 * what was scanned.
 */
export async function scanSecrets({bin, root, history = 'full', tracked, timeoutMs, deepen = true, shallowNote = null}) {
  const files = await leaks(bin, ['dir', root], root, timeoutMs);
  if (!files.out) return {status: 'failed', reason: files.timedOut ? 'Timed out.' : clip(files.stderr || `exit ${files.code}`, 500), secrets: [], history: null};
  const trackedSet = tracked ? new Set(tracked) : null;
  const rel = (p) => String(p ?? '').replace(root.endsWith('/') ? root : `${root}/`, '');
  const current = files.out
    .map((f) => ({...f, File: rel(f.File)}))
    .filter((f) => !trackedSet || trackedSet.has(f.File))
    .map((f) => secretOf(f, {root, current: true}));

  let hist = {scanned: false, from: null, to: null, commits: 0, note: null};
  let past = [];
  if (history !== 'none') {
    const head = (await git(['rev-parse', 'HEAD'], root)).stdout.trim() || null;
    const shallow = (await git(['rev-parse', '--is-shallow-repository'], root)).stdout.trim() === 'true';
    let from = history !== 'full' && /^[0-9a-f]{40}$/.test(history) ? history : null;
    if (shallow && deepen) {
      /* The default checkout has one commit: deepen it for the history scan. */
      const deepened = await git(['fetch', '--unshallow', '--quiet', '--no-tags'], root);
      if (deepened.code !== 0) hist.note = 'The checkout is shallow and could not be deepened, so only its newest commit was read. Set fetch-depth: 0 on actions/checkout.';
    } else if (shallow && shallowNote) {
      hist.note = shallowNote;
    }
    if (from && (await git(['cat-file', '-e', `${from}^{commit}`], root)).code !== 0) from = null;
    const args = ['git', root];
    if (from) args.push('--log-opts', `${from}..HEAD`);
    const h = await leaks(bin, args, root, timeoutMs);
    if (h.out) {
      const count = await git(['rev-list', '--count', from ? `${from}..HEAD` : 'HEAD'], root);
      hist = {scanned: true, from, to: head, commits: Number(count.stdout.trim()) || 0, note: hist.note};
      /* A finding still in the files is reported once, from the files. */
      const inFiles = new Set(current.map((c) => `${c.rule}|${c.path}|${c.line}`));
      past = h.out
        .map((f) => ({...f, File: rel(f.File)}))
        .filter((f) => !inFiles.has(`${f.RuleID}|${f.File}|${f.StartLine}`))
        .map((f) => secretOf(f, {root, current: false}));
    } else {
      hist.note = clip(h.stderr || 'The history could not be read.', 300);
    }
  }
  /* The same secret added in several commits: once. */
  const byPrint = new Map();
  for (const s of [...current, ...past]) if (!byPrint.has(s.fingerprint)) byPrint.set(s.fingerprint, s);
  return {status: 'ok', reason: null, secrets: [...byPrint.values()].slice(0, 2000), history: hist};
}
