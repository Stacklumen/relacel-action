/*
 * IS IT A SECRET? The secrets engine finds strings that look like keys; many
 * are not: a publishable key a browser is meant to have, a file's SHA-256 in
 * a manifest, a request id, "sk_test_xxxxxxxx" in a README, the access key
 * id inside a pre-signed upload form. This judges each finding from its
 * value, read here from the file (or the commit) in memory, and from the
 * name it was assigned to. The value is never written, printed, kept or
 * sent: only the verdict leaves this module.
 *
 * A finding is set aside (counted, its fingerprint sent so Relacel can close
 * an earlier report of it, never listed as a secret) when it is:
 *
 *   publishable  a key that is public by design: Stripe and Clerk pk_live_ /
 *                pk_test_, Supabase's anon key (a JWT whose role is anon) and
 *                sb_publishable_, Mapbox pk., PostHog phc_, Relacel Consent
 *                slc_pub_, a Firebase web API key in a Firebase config, a
 *                captcha site key, anything named a public key
 *   digest       an entropy guess (generic-api-key) on a hex digest, a UUID
 *                or an SRI hash, unless it was assigned to a name that says
 *                secret, token, password or api key
 *   identifier   an entropy guess on something named like an id that
 *                happens to end in "key": request_key, cache_key, sort_key ...;
 *                or any value written as an object's key ({'3f2a…': 'Yelp'}),
 *                which names an entry (an option id, a lookup's key): a
 *                credential is a value, not a key
 *   placeholder  xxxx, <your-key>, ${KEY}, "...", a truncated JWT, a private
 *                key block with no key in it, jwt.io's sample token, or a
 *                capture that is a line of the file's own syntax
 *   presigned    an access key id (or a form field) inside a pre-signed
 *                upload policy or URL: the id is public in those by design,
 *                the signature expires, and no secret key is there
 *   generated    an entropy guess in built or vendored output or a manifest
 *                of hashes (paths.mjs); a provider-format key there is still
 *                reported
 *
 * Everything else is reported. Test files are reported too, and Relacel
 * marks them in a test file at low severity.
 */

export const GENERIC_RULES = new Set(['generic-api-key']);

/** Prefixes that only secrets carry: a name saying "public" never makes these publishable. */
const SECRET_PREFIX = /^(?:(?:sk|rk)_(?:live|test|prod)_|whsec_|gh[pousr]_|github_pat_|glpat-|xox[abposr]-|AKIA|ASIA|sk-|sbp_|sb_secret_|slc_sec_|shp(?:at|ss|ca|pa)_|npm_|pypi-|SG\.|dop_v1_|lin_api_|sntrys_|phx_|-----BEGIN)/;

const HEX_DIGEST = /^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{96}|[0-9a-f]{128}|[0-9A-F]{32}|[0-9A-F]{40}|[0-9A-F]{64})$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SRI = /^sha(?:1|256|384|512)-[A-Za-z0-9+/]{27,86}={0,2}$/;
const isDigest = (v) => HEX_DIGEST.test(v) || UUID.test(v) || SRI.test(v);

/** Names that say the value is a credential, whatever it looks like. */
const SECRET_NAME = /(secret|passw|pwd|token|private|credential|auth(?!or)|signing|salt|api[_.-]?key|apikey|access[_.-]?key|client[_.-]?key|master[_.-]?key|encryption[_.-]?key|session[_.-]?key|webhook)/i;
/** Names that say the value is a hash or an id. */
const HASH_NAME = /(hash|sha\d*|md5|digest|checksum|integrity|etag|commit|revision|fingerprint|uuid|guid|(?:^|[_.-])id$|[a-z]Id$|IDs?$)/;
/** Names ending in "key" that are ids, not credentials. */
const ID_KEY_NAME = /(?:^|[_.-]|[a-z])(?:request|idempotency|cache|storage|sort|partition|primary|foreign|i18n|translation|route|handle|lookup|dedupe?|object|file|bucket|image|asset|row|record|item|entity|message|event|state|query|map|group|order|tab|panel|menu|nav|react|list|unique|natural|composite|surrogate|column|field|label|slot|step|form|local[_.-]?storage|session[_.-]?storage)[_.-]?key$/i;

/** The name a value was assigned to, from the engine's redacted match ("STRIPE_KEY: 'REDACTED'"). */
export function keyNameOf(match) {
  const pre = String(match ?? '').split('REDACTED')[0] ?? '';
  return /([A-Za-z_$][\w$.-]*)\\?["'`]?\s*(?:=|:|=>|,|\|\||\?=|:=|::=|\s)?\s*\\?["'`]?\s*$/.exec(pre)?.[1] ?? '';
}

function b64json(s) {
  try {
    return JSON.parse(Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
  } catch {
    return null;
  }
}

/** A JWT's verdict: 'publishable' (Supabase anon), 'placeholder' (truncated, or jwt.io's sample), or null. */
function jwtVerdict(v) {
  if (!/^eyJ/.test(v)) return null;
  const parts = v.split('.');
  if (parts.length < 3 || parts.some((p) => p.length < 4) || /\.\.\.|…/.test(v)) return 'placeholder';
  const head = b64json(parts[0]);
  const body = b64json(parts[1]);
  if (!head || !body) return 'placeholder';
  if (body.role === 'anon') return 'publishable';
  if (body.name === 'John Doe' && String(body.sub) === '1234567890') return 'placeholder';
  return null;
}

/** Placeholder text, after any provider prefix ("sk_test_") is taken off. */
export function isPlaceholder(v) {
  const s = String(v ?? '');
  if (!s) return true;
  if (/[<>{}]|\$\{|%s|\.\.\.|\*{3}|…/.test(s)) return true;
  const core = s.replace(/^[a-z]{2,8}_(?:live|test|prod)_/i, '').replace(/^(?:AKIA|ASIA)/, '');
  if (/(x{4,}|X{4,}|0{8,}|1{8,}|12345678|abcdefgh|your[_-]|example|placeholder|changeme|change[_-]me|dummy|fake|sample|redacted|insert[_-]|replace[_-]?me|todo|not[_-]?a[_-]?real|lorem)/i.test(core)) return true;
  if (/(?:^|[_-])(?:test|mock|demo|local|dev)(?:[_-]|$)/i.test(core)) return true;
  if (core.length >= 8 && new Set(core).size <= 4) return true;
  if (/^(.{1,4})\1{3,}$/.test(core)) return true;
  return false;
}

/** A private key block with no key in it: "-----BEGIN PRIVATE KEY-----\n...\n-----END". */
function emptyKeyBlock(v) {
  const body = /-----BEGIN[^-]*-----([\s\S]*?)(?:-----END|$)/.exec(v)?.[1] ?? '';
  const b64 = body.replace(/\\[nr]/g, '').replace(/[^A-Za-z0-9+/=]/g, '');
  return b64.length < 40 || /\.\.\.|…|x{4,}/i.test(body);
}

/** A pre-signed upload policy or URL: an access key id there is public by design. */
export const isPresigned = (text) => /X-Amz-Credential|AWSAccessKeyId|x-amz-credential/.test(text) && /X-Amz-Signature|x-amz-signature|Signature=|"policy"|"expiration"|"conditions"/.test(text);

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** The value is written as an object's key ('3f2a…': 'Yelp', or a YAML key): it names an entry, it is not one. */
export function isObjectKey(v, text) {
  if (!v) return false;
  return new RegExp(`(?:^|[{,\\s])(["'\`]?)${escapeRe(v)}\\1\\s*:(?![:=])`, 'm').test(String(text ?? ''));
}

/** Live or test mode, where the format says (sk_live_, rk_test_ ...). */
export function modeOf(v) {
  const m = /^[a-z]{2,8}_(live|test|prod)_/i.exec(String(v ?? ''));
  if (!m) return null;
  return m[1].toLowerCase() === 'test' ? 'test' : 'live';
}

/**
 * The verdict on one finding.
 *
 *   rule     the engine's rule id
 *   value    the matched secret, in memory (null when it could not be read)
 *   keyName  the name it was assigned to (keyNameOf)
 *   context  the text around it (its line and neighbours, a decoded blob)
 *   pathKind 'generated', 'test' or null (paths.mjs)
 *
 * Resolves {aside: reason or null, mode: 'live' | 'test' | null}.
 */
export function judgeSecret({rule, value, keyName = '', context = '', pathKind = null}) {
  const v = typeof value === 'string' ? value.trim().replace(/^["'`]|["'`]$/g, '') : null;
  const generic = GENERIC_RULES.has(rule);
  const mode = v ? modeOf(v) : null;
  const byValue = valueVerdict({rule, v, keyName, context, generic});
  if (byValue) return {aside: byValue, mode};
  /* Built or vendored output, a lockfile, a manifest of hashes: an entropy guess (or a provider rule matching a bare digest) is not the repository's secret. */
  if (pathKind === 'generated' && (generic || (v && HEX_DIGEST.test(v)))) return {aside: 'generated', mode};
  return {aside: null, mode};
}

function valueVerdict({rule, v, keyName, context, generic}) {
  const out = (aside) => aside;
  if ((rule === 'aws-access-token' || generic) && isPresigned(context)) return out('presigned');
  if (!v) return out(null);

  if (/^pk_(?:live|test)_[A-Za-z0-9_$=-]{8,}$/.test(v) || /^sb_publishable_/.test(v) || /^pk\.eyJ/.test(v) || /^phc_[A-Za-z0-9]{20,}$/.test(v) || /^slc_pub_[A-Za-z0-9]{16,}$/.test(v)) return out('publishable');
  const jwt = jwtVerdict(v);
  if (jwt) return out(jwt);
  if (/^AIza[0-9A-Za-z_-]{35}$/.test(v) && /firebase|authDomain|messagingSenderId|storageBucket|measurementId/i.test(context)) return out('publishable');
  if (/(?:^|[_.-])site[_.-]?key$|sitekey$/i.test(keyName) && !SECRET_PREFIX.test(v)) return out('publishable');
  if (/(?:^|[_.-]|[a-z])public[_.-]?key$|publickey$|pubkey$|PUBLIC_KEY$/i.test(keyName) && !SECRET_PREFIX.test(v) && !/PRIVATE/.test(v)) return out('publishable');

  if (rule === 'private-key' && emptyKeyBlock(v)) return out('placeholder');
  if (rule !== 'private-key' && isPlaceholder(v)) return out('placeholder');
  /* The engine's capture ran into the file's own syntax (pattern-not: "stringData, or the bare key pattern-not:): config, not a value. A password with spaces has no key syntax in it and is still judged. */
  if (rule !== 'private-key' && (/^[\w.-]+:$/.test(v) || (/\s/.test(v) && /[:=]\s*["'`]|["'`]\s*[:=]|^[\w.-]+:\s/.test(v)))) return out('placeholder');
  if (rule !== 'private-key' && !SECRET_PREFIX.test(v) && isObjectKey(v, context)) return out('identifier');

  if (generic) {
    if (isDigest(v) && (HASH_NAME.test(keyName) || !SECRET_NAME.test(keyName))) return out('digest');
    if (ID_KEY_NAME.test(keyName) && !SECRET_PREFIX.test(v)) return out('identifier');
  }
  return out(null);
}

/**
 * The matched value, from the text the engine read and its redacted match.
 * `line` is the finding's line (or its lines joined, for a multi-line
 * match); `startColumn` and `endColumn` the engine's (1-based, inclusive);
 * `decoded` the engine's decoding tag ('base64', 'hex', 'percent') when it
 * found the secret inside an encoded run. Resolves {value, context}: the
 * value (or null) and the text to judge it in (the line, and the decoded
 * run when there is one).
 */
export function valueOf({line, match, startColumn, endColumn, decoded = null}) {
  const text = String(line ?? '');
  const m = String(match ?? '');
  const at = m.indexOf('REDACTED');
  let hay = text;
  let context = text;
  if (decoded) {
    /* The engine's columns count bytes, so a wide character earlier in the line moves them: decode every encoded run in the line instead. */
    const runs = decoded === 'hex' ? text.match(/(?:[0-9a-fA-F]{2}){12,}/g) : decoded === 'percent' ? text.match(/(?:%[0-9a-fA-F]{2}|[\w.~-]){12,}/g) : text.match(/[A-Za-z0-9+/_-]{16,}={0,2}/g);
    hay = (runs ?? []).map((r) => decode(r, decoded)).filter((d) => d && printable(d)).join('\n');
    context = `${text}\n${hay}`;
  }
  if (at < 0) return {value: null, context};
  const pre = m.slice(0, at);
  const post = m.slice(at + 'REDACTED'.length);
  const from = decoded ? 0 : Math.max(0, (startColumn ?? 1) - 2);
  let i = pre ? hay.indexOf(pre, from) : Math.max(0, (startColumn ?? 1) - 1);
  if (i < 0 && pre) i = hay.indexOf(pre);
  if (i < 0) return {value: null, context};
  let start = i + pre.length;
  /* With nothing before the secret in the match, the column is the secret's own; step over a quote the column may land on. */
  if (!pre && /["'`]/.test(hay[start] ?? '')) start++;
  let end = post ? hay.indexOf(post, start) : -1;
  if (end < 0) {
    const rest = hay.slice(start);
    const stop = /["'`\s,;)\]}]/.exec(rest);
    end = start + (stop ? stop.index : rest.length);
  }
  const value = hay.slice(start, end);
  return {value: value || null, context};
}

/** Mostly text, not the bytes of an image or a key. */
const printable = (s) => s.length > 0 && (s.match(/[\x20-\x7e\n\r\t]/g)?.length ?? 0) / s.length > 0.9;

function decode(span, kind) {
  try {
    if (kind === 'hex') return Buffer.from(span.replace(/[^0-9a-fA-F]/g, ''), 'hex').toString('utf8');
    if (kind === 'percent') return decodeURIComponent(span);
    return Buffer.from(span.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
  } catch {
    return null;
  }
}
