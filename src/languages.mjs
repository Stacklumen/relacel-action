/*
 * WHAT IS IN THE REPOSITORY: its languages, its infrastructure files and its
 * dependency manifests, and which engine and rule pack covers each. The
 * coverage matrix on Relacel's Security screen is drawn from this, so a
 * language with no rule pack, or a manifest no engine can read, shows as a
 * gap instead of being skipped in silence.
 */
import {readdirSync, statSync, openSync, readSync, closeSync} from 'node:fs';
import {join, basename, extname, relative} from 'node:path';
import {run} from './util.mjs';

/** Source languages: extensions, and the Relacel rule pack that reads them (null: none yet, a gap). */
export const LANGUAGES = {
  javascript: {name: 'JavaScript', ext: ['.js', '.mjs', '.cjs', '.jsx'], pack: 'javascript', ecosystems: ['npm']},
  typescript: {name: 'TypeScript', ext: ['.ts', '.tsx', '.mts', '.cts'], pack: 'javascript', ecosystems: ['npm']},
  python: {name: 'Python', ext: ['.py', '.pyi'], pack: 'python', ecosystems: ['pypi']},
  go: {name: 'Go', ext: ['.go'], pack: 'go', ecosystems: ['go']},
  java: {name: 'Java', ext: ['.java'], pack: 'java', ecosystems: ['maven']},
  kotlin: {name: 'Kotlin', ext: ['.kt', '.kts'], pack: 'kotlin', ecosystems: ['maven']},
  csharp: {name: 'C#', ext: ['.cs'], pack: 'csharp', ecosystems: ['nuget']},
  php: {name: 'PHP', ext: ['.php', '.phtml'], pack: 'php', ecosystems: ['composer']},
  ruby: {name: 'Ruby', ext: ['.rb', '.rake', '.gemspec'], names: ['Rakefile', 'Gemfile'], pack: 'ruby', ecosystems: ['bundler']},
  rust: {name: 'Rust', ext: ['.rs'], pack: 'rust', ecosystems: ['cargo']},
  swift: {name: 'Swift', ext: ['.swift'], pack: 'swift', ecosystems: ['swiftpm', 'cocoapods']},
  c: {name: 'C', ext: ['.c', '.h'], pack: 'cpp', ecosystems: ['conan', 'vcpkg']},
  cpp: {name: 'C++', ext: ['.cc', '.cpp', '.cxx', '.hpp', '.hh', '.hxx'], pack: 'cpp', ecosystems: ['conan', 'vcpkg']},
  scala: {name: 'Scala', ext: ['.scala', '.sc'], pack: 'scala', ecosystems: ['maven']},
  elixir: {name: 'Elixir', ext: ['.ex', '.exs'], pack: 'elixir', ecosystems: ['mix']},
  dart: {name: 'Dart', ext: ['.dart'], pack: 'dart', ecosystems: ['pub']},
  bash: {name: 'Shell', ext: ['.sh', '.bash'], pack: 'bash', ecosystems: []},
  /* Seen and named, with no rule pack yet: shown as gaps. */
  objectivec: {name: 'Objective-C', ext: ['.m', '.mm'], pack: null, ecosystems: ['cocoapods']},
  perl: {name: 'Perl', ext: ['.pl', '.pm'], pack: null, ecosystems: []},
  lua: {name: 'Lua', ext: ['.lua'], pack: null, ecosystems: []},
  r: {name: 'R', ext: ['.r', '.R'], pack: null, ecosystems: ['cran']},
  haskell: {name: 'Haskell', ext: ['.hs'], pack: null, ecosystems: ['hackage']},
  clojure: {name: 'Clojure', ext: ['.clj', '.cljs', '.cljc'], pack: null, ecosystems: ['maven']},
  groovy: {name: 'Groovy', ext: ['.groovy'], pack: null, ecosystems: ['maven']},
  powershell: {name: 'PowerShell', ext: ['.ps1', '.psm1'], pack: null, ecosystems: []},
  solidity: {name: 'Solidity', ext: ['.sol'], pack: null, ecosystems: []},
  vb: {name: 'Visual Basic', ext: ['.vb'], pack: null, ecosystems: ['nuget']},
  julia: {name: 'Julia', ext: ['.jl'], pack: null, ecosystems: []},
  ocaml: {name: 'OCaml', ext: ['.ml', '.mli'], pack: null, ecosystems: []},
};

/** Infrastructure as code: how each kind is recognised, the rule pack, and whether the IaC engine reads it. */
export const INFRA = {
  terraform: {name: 'Terraform', pack: 'terraform', iac: true},
  cloudformation: {name: 'CloudFormation', pack: 'cloudformation', iac: true},
  kubernetes: {name: 'Kubernetes', pack: 'kubernetes', iac: true},
  helm: {name: 'Helm', pack: null, iac: true},
  dockerfile: {name: 'Dockerfile', pack: 'dockerfile', iac: true},
};

/** Lockfiles and manifests, by ecosystem; `read` is false where the dependency engine cannot read the file, with what would make it readable. */
export const MANIFESTS = [
  {eco: 'npm', match: /^(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock)$/},
  {eco: 'npm', match: /^package\.json$/, read: false, hint: 'Commit a lockfile (package-lock.json, yarn.lock, pnpm-lock.yaml or bun.lock) so exact versions can be checked.', lockOf: /^(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock)$/},
  {eco: 'pypi', match: /^(requirements[\w.-]*\.txt|poetry\.lock|Pipfile\.lock|uv\.lock|pdm\.lock|pylock\.toml)$/},
  {eco: 'pypi', match: /^pyproject\.toml$/, read: false, hint: 'Commit a lockfile (poetry.lock, uv.lock, pdm.lock) or a requirements.txt with pinned versions.', lockOf: /^(requirements[\w.-]*\.txt|poetry\.lock|Pipfile\.lock|uv\.lock|pdm\.lock|pylock\.toml)$/},
  {eco: 'go', match: /^go\.mod$/},
  {eco: 'cargo', match: /^Cargo\.lock$/},
  {eco: 'cargo', match: /^Cargo\.toml$/, read: false, hint: 'Commit Cargo.lock so exact versions can be checked.', lockOf: /^Cargo\.lock$/},
  {eco: 'maven', match: /^(pom\.xml|gradle\.lockfile|buildscript-gradle\.lockfile|verification-metadata\.xml)$/},
  {eco: 'maven', match: /^build\.gradle(\.kts)?$/, read: false, hint: 'Turn on Gradle dependency locking (gradle.lockfile) so exact versions can be checked.', lockOf: /^(gradle\.lockfile|verification-metadata\.xml)$/},
  {eco: 'maven', match: /^build\.sbt$/, read: false, hint: 'sbt builds are not read yet; publish a pom.xml or an SBOM (sbom.cdx.json) from the build.'},
  {eco: 'nuget', match: /^(packages\.lock\.json|packages\.config|.+\.deps\.json)$/},
  {eco: 'nuget', match: /^.+\.(csproj|fsproj|vbproj)$/, read: false, hint: 'Set RestorePackagesWithLockFile so packages.lock.json is committed.', lockOf: /^packages\.lock\.json$/},
  {eco: 'composer', match: /^composer\.lock$/},
  {eco: 'composer', match: /^composer\.json$/, read: false, hint: 'Commit composer.lock so exact versions can be checked.', lockOf: /^composer\.lock$/},
  {eco: 'bundler', match: /^(Gemfile\.lock|gems\.locked)$/},
  {eco: 'pub', match: /^pubspec\.lock$/},
  {eco: 'pub', match: /^pubspec\.yaml$/, read: false, hint: 'Commit pubspec.lock so exact versions can be checked.', lockOf: /^pubspec\.lock$/},
  {eco: 'mix', match: /^mix\.lock$/},
  {eco: 'cocoapods', match: /^Podfile\.lock$/},
  {eco: 'swiftpm', match: /^Package\.resolved$/},
  {eco: 'swiftpm', match: /^Package\.swift$/, read: false, hint: 'Commit Package.resolved so exact versions can be checked.', lockOf: /^Package\.resolved$/},
  {eco: 'conan', match: /^conan\.lock$/},
  {eco: 'vcpkg', match: /^vcpkg\.json$/, read: false, hint: 'vcpkg manifests are not in the public advisory databases yet; generate an SBOM from the build to have them checked.'},
  {eco: 'cran', match: /^renv\.lock$/},
  {eco: 'hackage', match: /^(cabal\.project\.freeze|stack\.yaml\.lock)$/},
  {eco: 'sbom', match: /\.(cdx|spdx)\.json$|^(bom|sbom)\.json$/},
];

const SKIP_DIRS = new Set(['.git', 'node_modules', 'vendor', '.venv', 'venv', '__pycache__', 'dist', 'build', 'target', '.next', '.terraform', 'Pods', '.gradle', '.idea']);
const MAX_FILES = 200_000;

/** Every tracked file (git ls-files), or a walk of the folder when it is not a git checkout. Paths are relative, with forward slashes. */
export async function listFiles(root) {
  const res = await run('git', ['ls-files', '-z', '--cached', '--others', '--exclude-standard'], {cwd: root, timeoutMs: 120_000}).catch(() => null);
  if (res && res.code === 0 && res.stdout) return res.stdout.split('\0').filter(Boolean).slice(0, MAX_FILES);
  const out = [];
  const walk = (dir) => {
    if (out.length >= MAX_FILES) return;
    let entries;
    try {
      entries = readdirSync(dir, {withFileTypes: true});
    } catch {
      return;
    }
    for (const e of entries) {
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) walk(join(dir, e.name));
      } else if (e.isFile()) out.push(relative(root, join(dir, e.name)).split('\\').join('/'));
    }
  };
  walk(root);
  return out;
}

function head(path, n = 4096) {
  try {
    const fd = openSync(path, 'r');
    const buf = Buffer.alloc(n);
    const read = readSync(fd, buf, 0, n, 0);
    closeSync(fd);
    return buf.subarray(0, read).toString('utf8');
  } catch {
    return '';
  }
}

const byExt = new Map();
for (const [id, l] of Object.entries(LANGUAGES)) for (const e of l.ext) byExt.set(e, id);
const byName = new Map();
for (const [id, l] of Object.entries(LANGUAGES)) for (const n of l.names ?? []) byName.set(n, id);

const VENDORED = /(^|\/)(node_modules|vendor|third_party|\.venv|venv|dist|build|target|Pods)\//;

/** What kind of infrastructure file a path is, if any (reads the head of YAML and JSON files). */
export function infraKind(root, path) {
  const name = basename(path);
  if (/^(Dockerfile|Containerfile)(\..+)?$/.test(name) || /\.(Dockerfile|dockerfile)$/.test(name)) return 'dockerfile';
  if (/\.tf$/.test(name)) return 'terraform';
  if (name === 'Chart.yaml') return 'helm';
  if (/(^|\/)templates\/[^/]+\.(ya?ml|tpl)$/.test(path)) return null;
  if (/\.(ya?ml|json|template)$/.test(name)) {
    const text = head(join(root, path));
    if (/AWSTemplateFormatVersion|["']?Type["']?\s*:\s*["']?AWS::/.test(text)) return 'cloudformation';
    if (/^\s*apiVersion\s*:/m.test(text) && /^\s*kind\s*:/m.test(text)) return 'kubernetes';
  }
  return null;
}

/**
 * The repository's make-up. `languages` and `infra` with file counts and
 * bytes, `manifests` with whether the dependency engine reads each, and the
 * rule packs to run.
 */
export async function detect(root, {files} = {}) {
  const all = files ?? (await listFiles(root));
  const languages = new Map();
  const infra = new Map();
  const manifests = [];
  for (const path of all) {
    if (VENDORED.test(path)) continue;
    const name = basename(path);
    const lang = byName.get(name) ?? byExt.get(extname(name)) ?? byExt.get(extname(name).toLowerCase());
    if (lang) {
      let size = 0;
      try {
        size = statSync(join(root, path)).size;
      } catch {
        /* Listed but gone: counted without its size. */
      }
      const held = languages.get(lang) ?? {files: 0, bytes: 0};
      held.files++;
      held.bytes += size;
      languages.set(lang, held);
    }
    const kind = infraKind(root, path);
    if (kind) {
      const held = infra.get(kind) ?? {files: 0, paths: []};
      held.files++;
      if (held.paths.length < 20) held.paths.push(path);
      infra.set(kind, held);
    }
    for (const m of MANIFESTS) {
      if (!m.match.test(name)) continue;
      manifests.push({path, ecosystem: m.eco, readable: m.read !== false, hint: m.hint ?? null, lockOf: m.lockOf ?? null});
      break;
    }
  }
  /* A manifest with its lockfile beside it is no gap: the lockfile is read. */
  const dirs = new Map();
  for (const m of manifests) {
    const d = m.path.includes('/') ? m.path.slice(0, m.path.lastIndexOf('/')) : '';
    dirs.set(d, [...(dirs.get(d) ?? []), m]);
  }
  const kept = manifests
    .filter((m) => m.readable || !m.lockOf || !(dirs.get(m.path.includes('/') ? m.path.slice(0, m.path.lastIndexOf('/')) : '') ?? []).some((o) => o.readable && m.lockOf.test(basename(o.path))))
    .map(({lockOf: _l, ...m}) => m);

  const packs = new Set();
  for (const id of languages.keys()) if (LANGUAGES[id].pack) packs.add(LANGUAGES[id].pack);
  for (const id of infra.keys()) if (INFRA[id].pack) packs.add(INFRA[id].pack);

  return {
    languages: [...languages].map(([id, v]) => ({id, name: LANGUAGES[id].name, files: v.files, bytes: v.bytes, pack: LANGUAGES[id].pack, ecosystems: LANGUAGES[id].ecosystems})).sort((a, b) => b.bytes - a.bytes),
    infra: [...infra].map(([id, v]) => ({id, name: INFRA[id].name, files: v.files, pack: INFRA[id].pack, iac: INFRA[id].iac, paths: v.paths})),
    manifests: kept.slice(0, 500),
    packs: [...packs].sort(),
  };
}
