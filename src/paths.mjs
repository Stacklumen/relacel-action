/*
 * WHAT A PATH IS, for precision: the same rules for every engine, so a
 * result in built output, someone else's code or a test fixture is not
 * reported as a problem in the repository's own code.
 *
 *   generated  build output and vendored code: dist/, build/, .next/, out/,
 *              node_modules/, vendor/ and the like, minified files
 *              (*.min.js, or a .js file whose lines are thousands of
 *              characters long), built static HTML pages (an Astro or Next
 *              export), and manifests full of hashes (lockfiles, *.sync.json,
 *              any file that is mostly hex digests)
 *   test       tests, specs, fixtures, mocks and examples: test/, tests/,
 *              __tests__/, fixtures/, *.test.ts, *_test.go, test_*.py,
 *              .env.example ...
 *
 * What each engine does with them (scan.mjs): the code and infrastructure
 * engines skip both by default; the secrets engine sets aside only its
 * entropy guesses in generated files (a key with a provider's own format is
 * still reported there: a live key in a built page is public) and reports
 * test files, which Relacel marks "in a test file" at low severity; the
 * dependency engine reads every lockfile.
 *
 * A repository can say more in .relacel.yml at its root (optional):
 *
 *   ignore:            paths every engine skips, beside these defaults
 *     - docs/samples/**
 *   include:           paths scanned even though a default would skip them
 *     - build/scripts/**
 *   tests: scan        scan test files with the code engines too (default: skip)
 *
 * A glob without a slash matches a file's name anywhere (*.gen.ts); one
 * with a slash is from the repository's root (src/legacy/**); a trailing
 * slash means everything under it (generated/).
 */
import {existsSync, openSync, readSync, closeSync, readFileSync} from 'node:fs';
import {join, basename} from 'node:path';

/** Folders of build output and vendored code, by name, at any depth. */
export const GENERATED_DIRS = [
  'dist', 'build', 'out', '.next', '.nuxt', '.output', '.svelte-kit', '.astro', '_astro', '.vercel', '.netlify', '.turbo', '.parcel-cache',
  '.docusaurus', 'storybook-static', 'coverage', '.nyc_output', 'node_modules', 'bower_components', 'jspm_packages', 'vendor', 'third_party',
  'Pods', 'Carthage', 'target', '.gradle', '.terraform', '.venv', 'venv', '__pycache__', '.tox', 'site-packages', '.yarn',
];
const GENERATED_DIR_SET = new Set(GENERATED_DIRS);

/** Files that are built, by name. */
const GENERATED_FILE = /(\.min(\.[\w-]+)?\.(m?js|cjs|css)|\.bundle\.m?js|\.chunk\.m?js|\.js\.map|\.css\.map|\.[0-9a-f]{12,}\.(m?js|css))$/i;

/** Lockfiles and manifests of hashes: read by the dependency engine, never code or secrets. */
const LOCKFILES = new Set([
  'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'bun.lockb', 'deno.lock', 'Cargo.lock', 'poetry.lock',
  'Pipfile.lock', 'uv.lock', 'pdm.lock', 'composer.lock', 'Gemfile.lock', 'gems.locked', 'go.sum', 'mix.lock', 'pubspec.lock', 'Podfile.lock',
  'Package.resolved', 'packages.lock.json', 'gradle.lockfile', 'flake.lock', 'conan.lock', 'renv.lock', 'cabal.project.freeze', 'stack.yaml.lock',
]);
const SYNC_MANIFEST = /(^|[.\-_])sync\.json$|(^|[.\-_])(checksums?|hashes|integrity|manifest-hashes)\.(json|txt|tsv)$/i;

/* ── Tests, fixtures, mocks and examples ─────────────────────────────────── */

/**
 * Test folders: these names exactly, or (for the unambiguous words) as a
 * word in the name ("dev-fixtures", "UI examples", "integration-tests"). A
 * folder like "speed-test" or "ab-testing" is a feature, not a test.
 */
const TEST_DIRS = new Set(['test', 'tests', 'testing', 'spec', 'specs', '__tests__', '__specs__', '__mocks__', '__fixtures__', '__snapshots__', 'cypress', 'playwright', 'test-data', 'test_data', 'test-utils', 'test_utils', 'testutils', 'test-helpers', 'test_helpers', 'testhelpers', 'testlib']);
const TEST_DIR_WORDS = new Set(['tests', 'fixture', 'fixtures', 'mock', 'mocks', 'stubs', 'testdata', 'example', 'examples', 'sample', 'samples', 'snapshots', 'e2e']);
const TEST_FILE = [
  /\.(test|spec|e2e|cy|stories|fixtures?|mocks?)\.[cm]?[jt]sx?$/i,
  /\.(test|spec)\.[a-z0-9]+$/i,
  /_test\.(go|py|rb|exs?|dart|rs|c|cc|cpp)$/,
  /^test_[^/]+\.py$/,
  /^conftest\.py$/,
  /(Test|Tests|Spec|IT)\.(java|kt|kts|scala|cs|swift|groovy|php)$/,
  /_spec\.rb$/,
  /^testing\.[cm]?[jt]s$/,
  /^(test-?utils?|test-?helpers?|setup-?tests?)\.[cm]?[jt]sx?$/i,
];
/** Example settings files: .env.example, config.sample.json, example.env. */
const EXAMPLE_FILE = /^\.env\.(example|sample|template|dist|defaults?|test|ci)$|\.(example|sample)(\.[a-z0-9]+)?$|^example\.[a-z0-9.]+$|^(sample|example)[-_][^/]+$/i;

const segments = (path) => String(path).replace(/^\.\//, '').split('/');

export function isTestPath(path) {
  const parts = segments(path);
  const name = parts.pop() ?? '';
  for (const dir of parts) {
    const d = dir.toLowerCase();
    if (TEST_DIRS.has(d)) return true;
    if (d.split(/[-_. ]+/).some((w) => TEST_DIR_WORDS.has(w))) return true;
  }
  return TEST_FILE.some((re) => re.test(name)) || EXAMPLE_FILE.test(name);
}

export function isGeneratedDir(path) {
  const parts = segments(path);
  parts.pop();
  return parts.some((d) => GENERATED_DIR_SET.has(d));
}

export const isLockOrHashManifest = (path) => LOCKFILES.has(basename(path)) || SYNC_MANIFEST.test(basename(path));

/** Generated from its path alone: a build or vendored folder, a minified or bundled name, a lockfile or a manifest of hashes. */
export const isGeneratedByPath = (path) => isGeneratedDir(path) || GENERATED_FILE.test(basename(path)) || isLockOrHashManifest(path);

function head(file, n) {
  try {
    const fd = openSync(file, 'r');
    const buf = Buffer.alloc(n);
    const read = readSync(fd, buf, 0, n, 0);
    closeSync(fd);
    return buf.subarray(0, read).toString('utf8');
  } catch {
    return '';
  }
}

/** A script or stylesheet that is minified: its opening 16 KB averages more than 300 characters a line. */
export function isMinified(text) {
  const t = String(text ?? '').slice(0, 16_384);
  if (t.length < 2048) return false;
  const lines = t.split('\n').length;
  return t.length / lines > 300;
}

/** A page a site generator built: its generator says so, or it loads the generator's hashed bundles. */
export function isBuiltHtml(text) {
  const t = String(text ?? '').slice(0, 16_384);
  return /<meta[^>]+name=["']generator["'][^>]+content=["'](Astro|Next\.js|Gatsby|Hugo|Jekyll|Docusaurus|VitePress|VuePress|Eleventy|Hexo|Nuxt|SvelteKit|Webflow|Framer|Gridsome|Zola|MkDocs)/i.test(t) || /["'(]\/(_astro|_next\/static|_nuxt|_app\/immutable|assets\/index-[\w-]{6,})\//.test(t) || /id=["']__NEXT_DATA__["']/.test(t);
}

/** Most of the file is hex digests (sha1, sha256, sha512) or SRI hashes: a manifest of hashes, whatever its name. */
export function isMostlyDigests(text) {
  const t = String(text ?? '');
  if (t.length < 512) return false;
  let chars = 0;
  let n = 0;
  for (const m of t.matchAll(/\b[0-9a-f]{40}\b|\b[0-9a-f]{64}\b|\b[0-9a-f]{128}\b|\bsha(?:1|256|384|512)-[A-Za-z0-9+/]{27,86}={0,2}/g)) {
    chars += m[0].length;
    n++;
  }
  return n >= 10 && chars / t.length > 0.25;
}

/**
 * What a file is, from its path and (for scripts, pages and data files) its
 * opening bytes: 'generated', 'test', or null (the repository's own code).
 * `read` returns a file's opening text (tests pass their own).
 */
export function classifyPath(root, path, {read = (p, n) => head(join(root, p), n)} = {}) {
  if (isGeneratedByPath(path)) return 'generated';
  const ext = (/\.([a-z0-9]+)$/i.exec(path)?.[1] ?? '').toLowerCase();
  if (['js', 'mjs', 'cjs', 'css'].includes(ext) && isMinified(read(path, 16_384))) return 'generated';
  if ((ext === 'html' || ext === 'htm') && isBuiltHtml(read(path, 16_384))) return 'generated';
  if (['json', 'tsv', 'csv', 'txt'].includes(ext) && isMostlyDigests(read(path, 65_536))) return 'generated';
  if (isTestPath(path)) return 'test';
  return null;
}

/* ── Globs and .relacel.yml ──────────────────────────────────────────────── */

/** A glob as a test on a repository-relative path (see the header for its meaning). */
export function globTest(glob) {
  let g = String(glob ?? '').trim().replace(/^\.\//, '').replace(/^\//, '');
  if (!g) return () => false;
  const dir = g.endsWith('/');
  if (dir) g = g.slice(0, -1);
  const anywhere = !g.includes('/') || g.startsWith('**/');
  const body = g
    .replace(/^\*\*\//, '')
    .split('**')
    .map((part) => part.split('*').map((s) => s.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\?/g, '[^/]')).join('[^/]*'))
    .join('.*');
  const re = new RegExp(`${anywhere ? '(^|/)' : '^'}${body}(/.*)?$`);
  return (path) => re.test(String(path ?? '').replace(/^\.\//, ''));
}

/** The small part of YAML .relacel.yml uses: top-level keys with a scalar, a [list] or "- item" lines. */
export function parseRepoConfig(text) {
  const out = {};
  let key = null;
  for (const raw of String(text ?? '').split('\n')) {
    const line = raw.replace(/\s+#.*$/, '').replace(/^#.*$/, '');
    if (!line.trim()) continue;
    const item = /^\s+-\s*(.+?)\s*$/.exec(line) ?? /^-\s*(.+?)\s*$/.exec(line);
    if (item && key) {
      (out[key] = Array.isArray(out[key]) ? out[key] : []).push(unquote(item[1]));
      continue;
    }
    const kv = /^([A-Za-z][\w-]*)\s*:\s*(.*?)\s*$/.exec(line);
    if (!kv) continue;
    key = kv[1];
    const v = kv[2];
    if (!v) out[key] = [];
    else if (/^\[.*\]$/.test(v)) out[key] = v.slice(1, -1).split(',').map((s) => unquote(s.trim())).filter(Boolean);
    else out[key] = unquote(v);
  }
  return out;
}
const unquote = (s) => String(s).replace(/^(['"])(.*)\1$/, '$2');

const list = (v) => (Array.isArray(v) ? v : typeof v === 'string' && v ? [v] : []).map(String).filter((s) => s.length <= 200).slice(0, 100);

/**
 * The repository's own say (.relacel.yml or .relacel.yaml at its root), with
 * the Action's paths-ignore input added. Never throws: a file that cannot be
 * read is the defaults.
 */
export function repoConfig(root, {extraIgnore = []} = {}) {
  let raw = {};
  for (const name of ['.relacel.yml', '.relacel.yaml']) {
    const file = join(root, name);
    if (!existsSync(file)) continue;
    try {
      raw = parseRepoConfig(readFileSync(file, 'utf8'));
    } catch {
      raw = {};
    }
    break;
  }
  const ignore = [...list(raw.ignore ?? raw['paths-ignore']), ...list(extraIgnore)];
  const include = list(raw.include);
  const tests = /^(scan|include|true|yes|on)$/i.test(String(raw.tests ?? '')) ? 'scan' : 'skip';
  return {ignore, include, tests};
}

/**
 * The questions every engine asks of a path, given the repository's config.
 *
 *   ignored(path)   the repository said to skip it (.relacel.yml, paths-ignore)
 *   kindOf(path)    'generated', 'test' or null, unless the repository said
 *                   to include it (then null)
 *   skipCode(path)  why the code and infrastructure engines leave it out:
 *                   'ignored', 'generated', 'test' (unless tests: scan), or null
 */
export function pathRules(root, config = {ignore: [], include: [], tests: 'skip'}, opts = {}) {
  const ignore = config.ignore.map(globTest);
  const include = config.include.map(globTest);
  const cache = new Map();
  const kindOf = (path) => {
    if (!cache.has(path)) cache.set(path, include.some((t) => t(path)) ? null : classifyPath(root, path, opts));
    return cache.get(path);
  };
  const ignored = (path) => ignore.some((t) => t(path)) && !include.some((t) => t(path));
  return {
    config,
    ignored,
    kindOf,
    skipCode(path) {
      if (ignored(path)) return 'ignored';
      const k = kindOf(path);
      if (k === 'generated') return 'generated';
      if (k === 'test' && config.tests !== 'scan') return 'test';
      return null;
    },
  };
}

/** The code engine's --exclude patterns for the defaults, so it does not read them at all (its results are filtered by skipCode too). */
export function codeExcludes(config) {
  const out = [...GENERATED_DIRS, '*.min.js', '*.min.mjs', '*.min.css', '*.bundle.js', '*.chunk.js', '*.map'];
  if (config.tests !== 'scan') out.push('test', 'tests', '__tests__', 'spec', 'specs', 'fixtures', '__fixtures__', '__mocks__', 'mocks', 'testdata', 'e2e', 'cypress', '*.test.*', '*.spec.*', '*_test.go', 'test_*.py');
  /* A folder the repository asked to scan, or one under it, is not excluded up front. */
  const named = new Set(config.include.flatMap((g) => String(g).split('/')));
  return [...out.filter((p) => !named.has(p)), ...config.ignore];
}
