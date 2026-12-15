/*
 * WHAT THE RUN SAYS, inside the customer's own CI and under their own token:
 * the job summary, annotations on the changed lines, and (when the workflow
 * grants checks: write) a check run named "Relacel security" on the commit.
 * Relacel's servers never write to the repository; this is the workflow
 * writing to itself with its own GITHUB_TOKEN.
 */
import {readFileSync} from 'node:fs';
import {log, summary, parseJson, clip} from './util.mjs';
import {send} from './client.mjs';

export const CHECK_NAME = 'Relacel security';
const SEV = ['critical', 'high', 'medium', 'low'];

/** The commit and pull request this run is about, from the runner's environment and event. */
export function commitOf(env = process.env) {
  let event = {};
  try {
    event = env.GITHUB_EVENT_PATH ? JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, 'utf8')) : {};
  } catch {
    /* No event file (a local run): the environment alone. */
  }
  const pr = event.pull_request ?? null;
  return {
    sha: pr?.head?.sha ?? env.GITHUB_SHA ?? null,
    ref: env.GITHUB_REF ?? null,
    event: env.GITHUB_EVENT_NAME ?? 'local',
    pullRequest: pr?.number ?? null,
    baseRef: pr?.base?.ref ?? env.GITHUB_BASE_REF ?? null,
    baseSha: pr?.base?.sha ?? null,
    defaultBranch: event.repository?.default_branch ?? null,
  };
}

const word = {pass: 'Passed', fail: 'Blocked', warn: 'Passed with warnings', unknown: 'Not checked'};

export function summaryMarkdown({engines, detected, answer, envelopePath}) {
  const gate = answer?.ok ? answer.data.gate : null;
  const lines = [];
  lines.push(`### ${CHECK_NAME}: ${gate ? word[gate.result] : word.unknown}`);
  if (gate?.reasons?.length) lines.push('', ...gate.reasons.map((r) => `- ${r}`));
  if (!answer?.ok && answer?.error) lines.push('', `> ${answer.error.message}`);
  if (gate?.counts?.new) lines.push('', `New on this ${answer.data.scope === 'change' ? 'change' : 'commit'}: ${SEV.map((s) => `${gate.counts.new[s] ?? 0} ${s}`).join(', ')}.`);
  lines.push('', '| Engine | Version | Result | Time |', '| --- | --- | --- | --- |');
  for (const e of engines) lines.push(`| ${e.id}${e.packs?.length ? ` (${e.packs.map((p) => p.id).join(', ')})` : ''} | ${e.version ?? ''} | ${e.status}${e.reason ? `: ${clip(e.reason, 120)}` : ''} | ${e.durationMs != null ? `${Math.round(e.durationMs / 100) / 10}s` : ''} |`);
  const aside = engines.filter((e) => e.setAside && Object.keys(e.setAside).length).map((e) => `${e.id}: ${Object.entries(e.setAside).map(([why, n]) => `${n} ${why}`).join(', ')}`);
  if (aside.length) lines.push('', `Set aside (not your code, or not a secret): ${aside.join('; ')}.`);
  const gaps = detected.languages.filter((l) => !l.pack).map((l) => l.name);
  if (gaps.length) lines.push('', `No rule pack yet for: ${gaps.join(', ')} (dependencies and secrets are still checked).`);
  const unread = detected.manifests.filter((m) => !m.readable);
  if (unread.length) lines.push('', ...unread.slice(0, 10).map((m) => `- ${m.path}: ${m.hint}`));
  if (answer?.ok && answer.data.url) lines.push('', `[Open in Relacel](${answer.data.url})`);
  if (envelopePath) lines.push('', `<sub>Results file: ${envelopePath}</sub>`);
  return lines.join('\n');
}

export function writeSummary(args) {
  summary(summaryMarkdown(args));
}

/** Annotations for the new findings Relacel named (at most 50, the API's limit per request). */
export function annotationsOf(answer) {
  const list = answer?.ok ? answer.data.newFindings ?? [] : [];
  return list
    .filter((f) => f.path)
    .slice(0, 50)
    .map((f) => ({
      path: f.path,
      start_line: f.line ?? 1,
      end_line: f.line ?? 1,
      annotation_level: f.severity === 'critical' || f.severity === 'high' ? 'failure' : f.severity === 'medium' ? 'warning' : 'notice',
      title: clip(`${f.severity}: ${f.title}`, 255),
      message: clip(`${f.kind}${f.engine ? ` · ${f.engine}` : ''}${f.rule ? ` · ${f.rule}` : ''}`, 1000),
    }));
}

export function annotate(answer) {
  for (const a of annotationsOf(answer).slice(0, 20)) log.annotate(a.annotation_level === 'failure' ? 'error' : a.annotation_level === 'warning' ? 'warning' : 'notice', {file: a.path, line: a.start_line, title: a.title}, a.message);
}

/** The check run, written by the workflow's own token. Resolves with a note when it could not be (no checks: write, a fork). */
export async function postCheck({token, commit, answer, env = process.env, apiUrl = env.GITHUB_API_URL || 'https://api.github.com'}) {
  const repo = env.GITHUB_REPOSITORY;
  if (!token || !repo || !commit.sha) return 'No token, repository or commit: no check run.';
  const gate = answer?.ok ? answer.data.gate : null;
  const conclusion = !gate ? 'neutral' : gate.result === 'fail' ? 'failure' : 'success';
  const body = {
    name: CHECK_NAME,
    head_sha: commit.sha,
    status: 'completed',
    conclusion,
    ...(answer?.ok && answer.data.url ? {details_url: answer.data.url} : {}),
    output: {
      title: gate ? `${word[gate.result]}${gate.reasons?.length ? `: ${clip(gate.reasons[0], 120)}` : ''}` : 'Results stayed in this run',
      summary: clip(gate ? gate.reasons.join('\n') || 'Nothing blocks this commit.' : (answer?.error?.message ?? 'Relacel could not be reached.'), 60000),
      annotations: annotationsOf(answer),
    },
  };
  const res = await send('POST', `${apiUrl}/repos/${repo}/check-runs`, {
    headers: {Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', 'Content-Type': 'application/json'},
    body: Buffer.from(JSON.stringify(body)),
  }).catch((e) => ({status: 0, body: String(e?.message ?? e)}));
  if (res.status === 201) return null;
  const why = parseJson(res.body)?.message ?? res.body;
  return res.status === 403 ? 'The check run needs `permissions: checks: write` on the job (a pull request from a fork never has it).' : `The check run was not written (HTTP ${res.status}: ${clip(why, 200)}).`;
}
