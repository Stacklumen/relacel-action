/*
 * TALKING TO RELACEL, with no stored secret.
 *
 * Each request carries a GitHub Actions OIDC token minted for this job
 * (permissions: id-token: write), with Relacel's audience. Relacel checks
 * GitHub's signature on it and reads from its claims which repository,
 * workflow, commit and run sent the results; it never trusts the envelope
 * for that. A token is used once: each request mints its own.
 */
import {request} from 'node:https';
import {request as plainRequest} from 'node:http';
import {log, parseJson} from './util.mjs';

export const DEFAULT_URL = 'https://www.relacel.com';
export const DEFAULT_AUDIENCE = 'https://relacel.com';

/** A fresh OIDC token for `audience`, or null when the job was not given id-token: write (a fork's pull request never is). */
export async function oidcToken(audience, env = process.env) {
  const url = env.ACTIONS_ID_TOKEN_REQUEST_URL;
  const bearer = env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  if (!url || !bearer) return null;
  const u = new URL(url);
  u.searchParams.set('audience', audience);
  const res = await send('GET', u.toString(), {headers: {Authorization: `bearer ${bearer}`, Accept: 'application/json'}});
  if (res.status !== 200) throw new Error(`GitHub did not mint an OIDC token (HTTP ${res.status}).`);
  const token = parseJson(res.body)?.value;
  if (!token) throw new Error('GitHub answered without an OIDC token.');
  log.mask(token);
  return token;
}

/** One HTTPS request; resolves with status and body text. */
export function send(method, url, {headers = {}, body = null, timeoutMs = 60_000} = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const fn = u.protocol === 'http:' && (u.hostname === 'localhost' || u.hostname === '127.0.0.1') ? plainRequest : request;
    if (u.protocol !== 'https:' && fn === request) return reject(new Error(`refused a non-https address: ${u.origin}`));
    const req = fn(u, {method, headers: {'User-Agent': 'relacel-action', ...headers, ...(body ? {'Content-Length': body.length} : {})}, timeout: timeoutMs}, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({status: res.statusCode, body: Buffer.concat(chunks).toString('utf8')}));
      res.on('error', reject);
    });
    req.on('timeout', () => req.destroy(new Error(`timed out: ${method} ${u.origin}${u.pathname}`)));
    req.on('error', reject);
    if (body) req.end(body);
    else req.end();
  });
}

async function withRetries(fn, tries = 3) {
  let last;
  for (let i = 0; i < tries; i++) {
    try {
      const res = await fn();
      if (res.status < 500 && res.status !== 429) return res;
      last = new Error(`HTTP ${res.status}`);
      last.res = res;
    } catch (e) {
      last = e;
    }
    await new Promise((r) => setTimeout(r, 1500 * 2 ** i));
  }
  if (last?.res) return last.res;
  throw last;
}

/** What Relacel knows of this repository before the scan: the last commit whose history it read, and its policy. Null when it cannot be asked. */
export async function getState({baseUrl, audience}) {
  const token = await oidcToken(audience);
  if (!token) return null;
  const res = await withRetries(() => send('GET', `${baseUrl}/app/api/relacel/scan/state`, {headers: {Authorization: `Bearer ${token}`, Accept: 'application/json'}}));
  const j = parseJson(res.body);
  if (res.status !== 200 || !j?.ok) {
    log.warn(`Relacel: ${j?.error?.message ?? `could not read this repository's scan state (HTTP ${res.status})`}`);
    return null;
  }
  return j.data;
}

/** Send the gzip-compressed envelope; resolves with Relacel's answer (the gate) or a refusal. */
export async function upload({baseUrl, audience, gz}) {
  const token = await oidcToken(audience);
  if (!token) return {ok: false, error: {code: 'no_token', message: 'This job has no OIDC token (add `permissions: id-token: write`; pull requests from forks never get one), so the results stay in this run.'}};
  const res = await withRetries(() =>
    send('POST', `${baseUrl}/app/api/relacel/scan/upload`, {
      headers: {Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', 'Content-Encoding': 'gzip', Accept: 'application/json'},
      body: gz,
      timeoutMs: 120_000,
    }),
  );
  const j = parseJson(res.body);
  if (j && typeof j.ok === 'boolean') return j;
  return {ok: false, error: {code: 'unavailable', message: `Relacel answered HTTP ${res.status}.`}};
}
