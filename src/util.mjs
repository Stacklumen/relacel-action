/*
 * Small helpers the Action shares: logging in the runner's own command
 * syntax, running a program with a time limit, and reading inputs. No
 * dependencies: the Action runs on the runner's own Node.
 */
import {spawn} from 'node:child_process';
import {appendFileSync} from 'node:fs';
import {createHash} from 'node:crypto';

/** An input as the runner passes it (INPUT_<NAME>, upper-cased, spaces as underscores). */
export function input(name, fallback = '') {
  const v = process.env[`INPUT_${name.replace(/ /g, '_').toUpperCase()}`];
  return v === undefined || v.trim() === '' ? fallback : v.trim();
}

export const bool = (v) => /^(true|yes|on|1)$/i.test(String(v).trim());
export const list = (v) => String(v ?? '').split(/[\n,]/).map((s) => s.trim()).filter(Boolean);

const esc = (s) => String(s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
const escProp = (s) => esc(s).replace(/:/g, '%3A').replace(/,/g, '%2C');

export const log = {
  info: (m) => process.stdout.write(`${m}\n`),
  notice: (m) => process.stdout.write(`::notice::${esc(m)}\n`),
  warn: (m) => process.stdout.write(`::warning::${esc(m)}\n`),
  error: (m) => process.stdout.write(`::error::${esc(m)}\n`),
  group: (t) => process.stdout.write(`::group::${esc(t)}\n`),
  end: () => process.stdout.write('::endgroup::\n'),
  /** An annotation on a file line (shown on the pull request's diff). */
  annotate: (level, {file, line, title}, message) =>
    process.stdout.write(`::${level} file=${escProp(file)}${line ? `,line=${line}` : ''}${title ? `,title=${escProp(title)}` : ''}::${esc(message)}\n`),
  /** Never print this value again in this job's log. */
  mask: (v) => v && process.stdout.write(`::add-mask::${v}\n`),
};

export function setOutput(name, value) {
  const file = process.env.GITHUB_OUTPUT;
  const v = String(value ?? '');
  if (file) appendFileSync(file, `${name}<<__RELACEL__\n${v}\n__RELACEL__\n`);
  else log.info(`output ${name}=${v}`);
}

export function summary(markdown) {
  const file = process.env.GITHUB_STEP_SUMMARY;
  if (file) appendFileSync(file, `${markdown}\n`);
}

/**
 * Run a program; resolve with its exit code and output. Never rejects for a
 * non-zero exit (the engines use exit codes to say "found something"), only
 * for a program that cannot start. Output past `maxBytes` is cut.
 */
export function run(cmd, args, {cwd, env, timeoutMs = 20 * 60_000, maxBytes = 256 * 1024 * 1024, input: stdin} = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, {cwd, env: {...process.env, ...env}, stdio: ['pipe', 'pipe', 'pipe']});
    const out = [];
    const err = [];
    let outBytes = 0;
    let errBytes = 0;
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGTERM');
      setTimeout(() => child.kill('SIGKILL'), 5000).unref();
    }, timeoutMs);
    child.stdout.on('data', (b) => {
      if (outBytes < maxBytes) out.push(b);
      outBytes += b.length;
    });
    child.stderr.on('data', (b) => {
      if (errBytes < 4 * 1024 * 1024) err.push(b);
      errBytes += b.length;
    });
    child.on('error', (e) => {
      clearTimeout(timer);
      reject(e);
    });
    child.on('close', (code, signal) => {
      clearTimeout(timer);
      resolve({code: code ?? (signal ? 128 : 1), stdout: Buffer.concat(out).toString('utf8'), stderr: Buffer.concat(err).toString('utf8'), timedOut, truncated: outBytes > maxBytes});
    });
    if (stdin !== undefined) child.stdin.end(stdin);
    else child.stdin.end();
  });
}

export const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');

/** Milliseconds since `t0`, whole. */
export const since = (t0) => Math.round(performance.now() - t0);

/** Parse JSON, or null. */
export function parseJson(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

/** Bounded text: at most `n` characters, with an ellipsis. */
export const clip = (s, n) => {
  const t = String(s ?? '');
  return t.length > n ? `${t.slice(0, n - 1)}…` : t;
};
