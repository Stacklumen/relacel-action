/*
 * DEPENDENCIES IN EVERY MAJOR ECOSYSTEM, PROVED WITH THE REAL ENGINE.
 *
 * test/fixtures/sca/<ecosystem>/ holds a lockfile or manifest per package
 * manager, each pinning a version with a published advisory. The dependency
 * engine, run the way the Action runs it, must read every one and find an
 * advisory in each ecosystem the public databases cover. vcpkg is the one
 * named gap: the engine has no reader for it, and the Action says so.
 *
 * Needs the engine (OSV_SCANNER=/path, or osv-scanner on PATH) and the
 * network (it asks osv.dev). Skipped, loudly, without them.
 */
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {existsSync} from 'node:fs';
import {join, dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {scanSca} from '../src/scanners/osv.mjs';
import {detect} from '../src/languages.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const FIX = join(ROOT, 'test', 'fixtures', 'sca');

function find() {
  if (process.env.OSV_SCANNER && existsSync(process.env.OSV_SCANNER)) return process.env.OSV_SCANNER;
  try {
    return execFileSync('sh', ['-c', 'command -v osv-scanner'], {encoding: 'utf8'}).trim() || null;
  } catch {
    return null;
  }
}
const BIN = find();

/* Each ecosystem: its fixture folder, the engine's name for it, and whether an advisory must be found (the public data covers it). */
const ECOSYSTEMS = [
  ['npm', 'npm', true],
  ['pnpm', 'npm', true],
  ['yarn', 'npm', true],
  ['bun', 'npm', true],
  ['pip', 'PyPI', true],
  ['poetry', 'PyPI', true],
  ['pipenv', 'PyPI', true],
  ['uv', 'PyPI', true],
  ['go', 'Go', true],
  ['cargo', 'crates.io', true],
  ['maven', 'Maven', true],
  ['gradle', 'Maven', true],
  ['nuget', 'NuGet', true],
  ['composer', 'Packagist', true],
  ['bundler', 'RubyGems', true],
  ['pub', 'Pub', true],
  ['mix', 'Hex', true],
  ['swiftpm', 'SwiftURL', true],
  ['cocoapods', 'CocoaPods', false],
  ['conan', 'ConanCenter', false],
];

test('the Action names vcpkg as a gap, not a silent skip', async () => {
  const d = await detect(join(FIX, 'vcpkg'), {files: ['vcpkg.json']});
  assert.equal(d.manifests[0].readable, false);
  assert.match(d.manifests[0].hint, /vcpkg/);
});

test('every lockfile is read, and each covered ecosystem has an advisory found', {skip: BIN ? false : 'osv-scanner is not installed (set OSV_SCANNER)'}, async () => {
  const res = await scanSca({bin: BIN, root: FIX, timeoutMs: 5 * 60_000});
  assert.equal(res.status, 'ok', res.reason ?? '');
  const results = res.osv.results;
  const rows = [];
  for (const [dir, eco, mustFind] of ECOSYSTEMS) {
    const mine = results.filter((r) => r.source.path.startsWith(`${dir}/`));
    /* Packages with no advisory are left out of the engine's results; an ecosystem without public data may have none listed. */
    const pkgs = mine.flatMap((r) => r.packages);
    const vulns = pkgs.reduce((n, p) => n + p.vulnerabilities.length, 0);
    rows.push(`${dir.padEnd(10)} ${eco.padEnd(12)} lockfiles=${mine.length} packages=${pkgs.length} advisories=${vulns}`);
    if (mustFind) {
      assert.ok(mine.length, `${dir}: the engine read nothing`);
      assert.ok(pkgs.every((p) => p.package.ecosystem === eco), `${dir}: ecosystem ${eco}`);
      assert.ok(vulns > 0, `${dir}: no advisory found`);
    }
  }
  console.log(`\nDEPENDENCY ECOSYSTEMS\n${rows.join('\n')}`);
});
