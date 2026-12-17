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
 * (history only), its entropy, whether its format says live or test mode,
 * and a fingerprint. The author, email and commit message are dropped. The
 * fingerprint of a secret in the files is a hash of its line with the
 * secret's span masked, so it is stable across runs and says nothing about
 * the value.
 *
 * Not every match is a secret: each is judged (secret-values.mjs) from its
 * value, read in memory from the file or the commit and never kept, and
 * from its path (paths.mjs). Publishable keys, digests, placeholders, ids,
 * pre-signed upload forms and entropy guesses in generated files are set
 * aside: counted by reason, and their fingerprints sent so Relacel closes
 * an earlier report of them. Never their values.
 */
import {readFileSync, mkdtempSync, rmSync} from 'node:fs';
import {spawn} from 'node:child_process';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {run, sha256, clip, parseJson} from '../util.mjs';
import {classifyPath} from '../paths.mjs';
import {judgeSecret, keyNameOf, valueOf} from '../secret-values.mjs';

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
export function secretOf(f, {root, current, mode = null}) {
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
    ...(mode ? {mode} : {}),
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

/** File contents at commits, in one `git cat-file --batch`: Map of "<commit>:<path>" to its text (null when missing or too big). */
export async function blobsAt(root, specs, {maxBytes = 8 * 1024 * 1024} = {}) {
  const out = new Map();
  const want = [...new Set(specs)].filter((s) => !/[\n\r]/.test(s));
  if (!want.length) return out;
  const res = await new Promise((resolve) => {
    const child = spawn('git', ['cat-file', '--batch'], {cwd: root, stdio: ['pipe', 'pipe', 'ignore']});
    const chunks = [];
    child.stdout.on('data', (b) => chunks.push(b));
    child.on('error', () => resolve(null));
    child.on('close', () => resolve(Buffer.concat(chunks)));
    child.stdin.end(`${want.join('\n')}\n`);
  });
  if (!res) return out;
  let at = 0;
  for (const spec of want) {
    const nl = res.indexOf(10, at);
    if (nl < 0) break;
    const header = res.subarray(at, nl).toString('utf8');
    at = nl + 1;
    const m = /^[0-9a-f]{40,64} (\w+) (\d+)$/.exec(header);
    if (!m) {
      out.set(spec, null);
      continue;
    }
    const size = Number(m[2]);
    out.set(spec, m[1] === 'blob' && size <= maxBytes ? res.subarray(at, at + size).toString('utf8') : null);
    at += size + 1;
  }
  return out;
}

/** The judge's verdict on one engine finding, from the text it was found in (the file now, or the file at its commit). */
export function judgeFinding(f, {text, path, pathKind}) {
  const lines = typeof text === 'string' ? text.split('\n') : [];
  const start = Math.max(1, Number(f.StartLine) || 1);
  const end = Math.max(start, Number(f.EndLine) || start);
  const line = end > start ? lines.slice(start - 1, end).join('\n') : (lines[start - 1] ?? '');
  const decoded = (f.Tags ?? []).map((t) => /^decoded:(\w+)$/.exec(String(t))?.[1]).find(Boolean) ?? null;
  const {value, context} = valueOf({line, match: f.Match, startColumn: end > start ? 1 : f.StartColumn, endColumn: f.EndColumn, decoded});
  const around = lines.slice(Math.max(0, start - 6), end + 5).join('\n');
  const rule = String(f.RuleID ?? '');
  /* A key block is judged whole; any other match that runs onto the next line (a name, then its value under it) by the value found in it. */
  const judged = end > start && (rule === 'private-key' || !value) ? line : value;
  return judgeSecret({rule, value: judged, keyName: keyNameOf(f.Match), context: `${context}\n${around}`, pathKind, path});
}

/**
 * Scan. `history`: 'full', 'none', or a commit to scan after ('<sha>': the
 * last one Relacel recorded). `deepen`: fetch the rest of a shallow
 * checkout's history first (the Action's default); off, a shallow checkout
 * is read as it is and `shallowNote` says so. `paths`: the repository's path
 * rules (paths.mjs pathRules); without them only the defaults apply.
 * Resolves with the secrets, the matches set aside (fingerprint and reason)
 * with their counts, and what was scanned.
 */
export async function scanSecrets({bin, root, history = 'full', tracked, timeoutMs, deepen = true, shallowNote = null, paths = null}) {
  const files = await leaks(bin, ['dir', root], root, timeoutMs);
  if (!files.out) return {status: 'failed', reason: files.timedOut ? 'Timed out.' : clip(files.stderr || `exit ${files.code}`, 500), secrets: [], setAside: [], setAsideCounts: {}, history: null};
  const trackedSet = tracked ? new Set(tracked) : null;
  const rel = (p) => String(p ?? '').replace(root.endsWith('/') ? root : `${root}/`, '');
  const ignored = (p) => !!paths?.ignored(p);
  const kindNow = (p) => (paths ? paths.kindOf(p) : classifyPath(root, p));

  const kept = [];
  const aside = [];
  const texts = new Map();
  const textNow = (p) => {
    if (!texts.has(p)) {
      let t = null;
      try {
        t = readFileSync(join(root, p), 'utf8');
      } catch {
        /* Unreadable: judged without its value. */
      }
      texts.set(p, t);
    }
    return texts.get(p);
  };
  const place = (f, s, verdict) => {
    if (verdict) aside.push({fingerprint: s.fingerprint, reason: verdict, current: s.current});
    else kept.push(s);
  };

  const currentRaw = files.out.map((f) => ({...f, File: rel(f.File)})).filter((f) => !trackedSet || trackedSet.has(f.File));
  for (const f of currentRaw) {
    if (ignored(f.File)) {
      place(f, secretOf(f, {root, current: true}), 'ignored');
      continue;
    }
    const {aside: why, mode} = judgeFinding(f, {text: textNow(f.File), path: f.File, pathKind: kindNow(f.File)});
    place(f, secretOf(f, {root, current: true, mode}), why);
  }
  texts.clear();

  let hist = {scanned: false, from: null, to: null, commits: 0, note: null};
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
      const inFiles = new Set(currentRaw.map((c) => `${c.RuleID}|${c.File}|${c.StartLine}`));
      const pastRaw = h.out.map((f) => ({...f, File: rel(f.File)})).filter((f) => !inFiles.has(`${f.RuleID}|${f.File}|${f.StartLine}`));
      const blobs = await blobsAt(root, pastRaw.filter((f) => f.Commit && !ignored(f.File)).map((f) => `${f.Commit}:${f.File}`));
      for (const f of pastRaw) {
        if (ignored(f.File)) {
          place(f, secretOf(f, {root, current: false}), 'ignored');
          continue;
        }
        const text = blobs.get(`${f.Commit}:${f.File}`) ?? null;
        const pathKind = classifyPath(root, f.File, {read: (_p, n) => (text ?? '').slice(0, n)});
        const {aside: why, mode} = judgeFinding(f, {text, path: f.File, pathKind});
        place(f, secretOf(f, {root, current: false, mode}), why);
      }
    } else {
      hist.note = clip(h.stderr || 'The history could not be read.', 300);
    }
  }
  /* The same secret added in several commits: once. */
  const byPrint = new Map();
  for (const s of kept) if (!byPrint.has(s.fingerprint)) byPrint.set(s.fingerprint, s);
  const asideBy = new Map();
  for (const a of aside) if (!byPrint.has(a.fingerprint) && !asideBy.has(a.fingerprint)) asideBy.set(a.fingerprint, a);
  const setAsideCounts = {};
  for (const a of asideBy.values()) setAsideCounts[a.reason] = (setAsideCounts[a.reason] ?? 0) + 1;
  return {
    status: 'ok',
    reason: null,
    secrets: [...byPrint.values()].slice(0, 2000),
    setAside: [...asideBy.values()].slice(0, 5000).map(({fingerprint, reason}) => ({fingerprint, reason})),
    setAsideCounts,
    history: hist,
  };
}
