#!/usr/bin/env node
/*
 * Re-pin an engine: node scripts/pin-engines.mjs <engine> <version>
 *
 * Reads the release's assets from GitHub, takes each one's SHA-256 from
 * GitHub's own digest AND from the project's checksums file where it
 * publishes one, refuses if the two disagree, and rewrites engines.lock.json.
 * Review the diff (and the release notes) before committing: a new pin is a
 * decision to trust that release.
 */
import {readFileSync, writeFileSync} from 'node:fs';

const [engine, version] = process.argv.slice(2);
const lock = JSON.parse(readFileSync(new URL('../engines.lock.json', import.meta.url), 'utf8'));
const e = lock.engines[engine];
if (!e || !/^\d+\.\d+\.\d+$/.test(version ?? '')) {
  console.error('usage: node scripts/pin-engines.mjs <engine> <x.y.z>');
  process.exit(2);
}
const repo = e.project.replace('https://github.com/', '');
const gh = async (path) => {
  const res = await fetch(`https://api.github.com/repos/${repo}${path}`, {headers: {Accept: 'application/vnd.github+json', 'User-Agent': 'relacel-action-pin'}});
  if (!res.ok) throw new Error(`GitHub answered ${res.status} for ${path}`);
  return res.json();
};
const release = await gh(`/releases/tags/v${version}`);
if (release.prerelease || release.draft) throw new Error('Refusing a pre-release or draft.');
const assets = new Map(release.assets.map((a) => [a.name, a]));
const sums = new Map();
const sumsAsset = release.assets.find((a) => /(checksums\.txt|SHA256SUMS)$/.test(a.name));
if (sumsAsset) {
  const text = await (await fetch(sumsAsset.browser_download_url)).text();
  for (const line of text.split('\n')) {
    const [sha, name] = line.trim().split(/\s+/);
    if (sha && name) sums.set(name, sha);
  }
}
for (const [platform, a] of Object.entries(e.assets)) {
  const name = a.url.split('/').pop().replaceAll(e.version, version);
  const asset = assets.get(name);
  if (!asset) throw new Error(`${name} is not in v${version}`);
  const digest = String(asset.digest ?? '').replace(/^sha256:/, '');
  if (!/^[0-9a-f]{64}$/.test(digest)) throw new Error(`${name}: GitHub gave no digest`);
  if (sums.size && sums.get(name) && sums.get(name) !== digest) throw new Error(`${name}: GitHub's digest and the checksums file disagree`);
  e.assets[platform] = {...a, url: a.url.replaceAll(`v${e.version}`, `v${version}`).replaceAll(e.version, version), sha256: digest};
  console.log(`${platform} ${name} ${digest}${sums.get(name) ? ' (matches the checksums file)' : ''}`);
}
e.version = version;
lock.pinnedAt = new Date().toISOString().slice(0, 10);
writeFileSync(new URL('../engines.lock.json', import.meta.url), `${JSON.stringify(lock, null, 2)}\n`);
