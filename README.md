# Relacel security

Security scanning in your own CI, gated in Relacel's Queue.

**This Action is optional.** Once a repository is connected to Relacel with
Security on, Relacel scans it itself, with nothing added to the repository:
it copies the default branch into an isolated, short-lived sandbox, runs this
repository's own scan there (`src/hosted.mjs`, the same engines, checksums
and rule packs as below), and deletes the copy after the scan. Add the Action
when you also want every pull request scanned in your own CI and gated before
it merges.

The Relacel Action scans a repository on every push to its default branch,
every pull request and once a week, with open-source engines at pinned,
verified versions:

| What | Engine | Reads |
| --- | --- | --- |
| Dependencies and their licences | OSV-Scanner | Every lockfile in the repository (table below) |
| Code (SAST) | Opengrep, with Relacel's own rule packs | 17 languages and 4 kinds of infrastructure ([rules/COVERAGE.md](rules/COVERAGE.md)) |
| Secrets | Gitleaks | Every file, and the git history (all of it on the first run, then only new commits) |
| Infrastructure as code | Trivy | Terraform, CloudFormation, Kubernetes, Helm, Dockerfiles |
| Container images | Trivy | Any image you name (one your workflow just built, for example) |

It sends what it found to Relacel, which merges it across engines and runs
(one problem found by two engines, or in three lockfiles, is one finding),
keeps each finding's life (first seen, fixed, reopened, suppressed with a
reason), scores dependency findings by how likely they are to be exploited
(EPSS), and decides the gate from your repository's policy. Only what is new
counts: a pull request is compared with the default branch, so nobody is
blocked by findings the repository already had.

The gate shows on the change in Relacel's Queue, as a "Relacel security" check
on the commit, and as the job's own result.

## Add it

Relacel's Security screen gives you this file, filled in, with a button that
opens GitHub's own "new file" page, or opens a pull request as you:

```yaml
# .github/workflows/relacel-security.yml
name: Relacel security
on:
  push:
    branches: [main]
  pull_request:
  schedule:
    - cron: '11 4 * * 1'
  workflow_dispatch:
jobs:
  scan:
    permissions:
      contents: read
      id-token: write   # proves to Relacel which repository and workflow this is; no secret to store
      checks: write     # the "Relacel security" check, written by this workflow's own token
    uses: Stacklumen/relacel-action/.github/workflows/scan.yml@v1
```

Calling Relacel's reusable workflow means the results are recognisably
Relacel's own steps (a repository's policy can require that). You can also use
the Action as a step in a job of yours:

```yaml
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0          # the whole history, for the secrets history scan
          persist-credentials: false
      - uses: Stacklumen/relacel-action@v1
        with:
          images: ghcr.io/acme/site:${{ github.sha }}   # optional
```

The repository must be connected to Relacel (Connections, GitHub) with
Security on for it.

## What it needs, and what it sends

* **No secret.** The job asks GitHub for an OIDC token (`id-token: write`) with
  Relacel's audience; Relacel checks GitHub's signature and reads the
  repository, workflow, commit and run from the token's claims. A token is used
  once.
* **What leaves the runner:** findings only. Rule ids, paths and line numbers,
  a hash of each matched line, package names and versions, advisory and
  licence ids, and for each secret its rule, file, line and a fingerprint of
  the line with the secret masked. Never a secret's value (Gitleaks runs with
  `--redact=100`, and the value read back to judge it stays in memory), never
  commit authors or emails, and no source code unless you set
  `include-snippets: true`.
* **What runs:** each engine is downloaded from its own project's GitHub
  release at the version in [engines.lock.json](engines.lock.json) and refused
  unless its SHA-256 is the pinned one. No upstream GitHub Action is used.
  See [LICENSES.md](LICENSES.md).
* **Pull requests from forks** get no OIDC token from GitHub, so their results
  stay in the run (the job summary lists them) and the job does not fail on
  Relacel's gate.

## What counts as a finding

A scan reports problems in your own code, not in what was built from it or
borrowed into it, and a string that looks like a key only when it is one.

* **Generated and vendored output** is skipped by the code and
  infrastructure engines: `dist/`, `build/`, `out/`, `.next/`,
  `node_modules/`, `vendor/` and the like, minified files (`*.min.js`, or a
  script whose lines run to thousands of characters), pages a site generator
  built, lockfiles and manifests of hashes (`*.sync.json`, or any file that
  is mostly digests). The dependency engine still reads every lockfile.
* **Test files** (`test/`, `__tests__/`, `fixtures/`, `*.test.ts`,
  `*_test.go`, `.env.example` and the like) are skipped by the code and
  infrastructure engines. Secrets in them are reported, and Relacel lists them
  as *in a test file* at low severity; they never block.
* **Not secrets:** before a match is sent, the Action judges it from its
  value (read in memory, never kept or sent) and its name. Publishable keys
  (Stripe and Clerk `pk_`, Supabase's anon key, a Firebase web key in its
  config, captcha site keys), digests, UUIDs and ids under a name that says
  nothing secret, placeholders (`xxxx`, `<your-key>`, a truncated JWT), the
  key id inside a pre-signed upload form, and entropy guesses in generated
  output are set aside: counted by reason, and sent only as fingerprints so
  Relacel can close an earlier report of one. A key in a provider's own format
  is always reported, wherever it is.

Your repository can say more in an optional `.relacel.yml` at its root:

```yaml
ignore:          # skipped by every engine, beside the defaults
  - docs/samples/**
  - "*.gen.ts"
include:         # scanned even though a default would skip it
  - build/scripts/**
tests: scan      # run the code engines over test files too (default: skip)
```

A glob without a slash matches a file's name anywhere; one with a slash is
from the repository's root; a trailing slash means everything under it.

## Relacel's own scans

`src/hosted.mjs` is the entry Relacel's hosted runner uses. It runs the same
scan as the Action (`src/scan.mjs`: detection, the pinned and verified
engines, the rule packs, the bounded envelope) on a checkout Relacel has
already made, with a bounded history it does not deepen, and writes the
envelope to a file. It sends nothing and prints only counts and engine
states. Relacel pins the exact commit of this repository it runs.

## Inputs

| Input | Default | |
| --- | --- | --- |
| `engines` | `osv-scanner,opengrep,gitleaks,trivy` | Which engines run. |
| `images` | | Container images to scan, one per line. |
| `history` | `auto` | Secrets in the history: `auto` (all on the first run, then new commits), `full`, `none`. |
| `fail-on` | `gate` | `gate`: fail the job when the policy blocks. `upload-error`: also when the results cannot be sent. `never`. |
| `check-run` | `true` | Write the "Relacel security" check (needs `checks: write`). |
| `include-snippets` | `false` | Send the matched line with each code finding. |
| `extra-rules` | | Rule files of your own to run beside Relacel's packs. |
| `paths-ignore` | | Globs every engine skips, beside the defaults and `.relacel.yml`. |
| `sarif-output` | | Also write the code and infrastructure results as SARIF here, for your own upload to GitHub code scanning. |
| `upload` | `true` | Off: scan and write the results file only. |
| `engine-timeout-minutes` | `20` | Per engine. |

Outputs: `gate` (`pass`, `warn`, `fail`, `unknown`), `new-findings`, `url`,
`envelope-path`, `sarif-path`.

## Languages and ecosystems

Code: Relacel's packs cover JavaScript and TypeScript, Python, Go, Java,
Kotlin, C#, PHP, Ruby, Rust, Swift, C and C++, Scala, Elixir, Dart and shell,
plus Terraform, Kubernetes, Dockerfiles and CloudFormation, each against the
same classes (injection of SQL, commands, LDAP and XPath; XSS; path
traversal; SSRF; unsafe deserialization; weak cryptography and hashing;
credentials in code; predictable randomness; open redirects; XXE; dangerous
eval), with a vulnerable fixture that must be found and a safe one that must
not for every rule. The table is [rules/COVERAGE.md](rules/COVERAGE.md). A
language with no pack yet (Lua, Perl, R and others) is named as a gap on the
Security screen; its dependencies and secrets are still checked.

Dependencies, proved by `test/sca.test.mjs` with the real engine:

| Ecosystem | Files |
| --- | --- |
| npm, pnpm, Yarn, Bun | package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock, bun.lock |
| Python | requirements*.txt, poetry.lock, Pipfile.lock, uv.lock, pdm.lock, pylock.toml |
| Go | go.mod (with call analysis when Go is installed: findings in code that is never called are marked) |
| Rust | Cargo.lock |
| Java, Kotlin, Scala | pom.xml (resolved), gradle.lockfile, verification-metadata.xml |
| .NET | packages.lock.json, packages.config, *.deps.json |
| PHP | composer.lock |
| Ruby | Gemfile.lock, gems.locked |
| Dart and Flutter | pubspec.lock |
| Elixir | mix.lock |
| Swift and Objective-C | Package.resolved, Podfile.lock |
| C and C++ | conan.lock (vcpkg is a named gap: no advisory database covers it yet) |
| Anything else | a CycloneDX or SPDX SBOM |

A manifest without its lockfile (package.json alone, pyproject.toml,
build.gradle without locking, Cargo.toml) is named as a gap with what to commit.

## Development

```sh
npm test                                   # everything
OPENGREP=/path/to/opengrep npm run test:rules   # the rule packs on their fixtures
GITLEAKS=/path/to/gitleaks node --test test/secrets.test.mjs   # what is and is not a secret, end to end
node scripts/coverage-table.mjs            # rewrite rules/COVERAGE.md
node scripts/install-engine.mjs opengrep   # a pinned, verified engine, printed path
node scripts/pin-engines.mjs trivy 0.78.0  # re-pin (review the diff and the release first)
```

A rule pack is `rules/<pack>/<pack>.yml` plus `coverage.json`, with fixtures in
`test/fixtures/rules/<pack>/` (`vulnerable.*` annotated with `ruleid:` comments
above each line that must be found; `safe.*` must be clean). Rule ids are
`relacel.<pack>.<class>.<name>`; every rule carries `relacel-class`,
`relacel-severity`, `cwe` and `source: relacel` metadata.

Run it locally on a checkout without sending anything:

```sh
INPUT_UPLOAD=false node src/main.mjs   # writes $RUNNER_TEMP/relacel/envelope.json (or /tmp/relacel)
```

## Releasing

1. `npm test` green, with the engines installed.
2. Tag `v1.x.y` on `main` and move `v1` to it (the reusable workflow calls
   `Stacklumen/relacel-action@v1`, so both move together).
3. Publish the release on GitHub (Marketplace listing: "Relacel security").

The Action's code is MIT licensed (LICENSE). The rules in `rules/` and their fixtures are under the Relacel Rules Licence (`rules/LICENSE`): read them and run them through this Action, but don't copy them into another product. Copyright Stacklumen LLC.
