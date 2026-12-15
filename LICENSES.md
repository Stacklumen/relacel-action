# Licences, and every licence decision behind this Action

Relacel sells security scanning (the Security add-on). Every engine, rule and
data source the Action touches was checked for whether it may be used inside a
paid product, and how. This file records each decision and why.

## This repository

| What | Licence | Decision |
| --- | --- | --- |
| The Action's code (`src/`, `action.yml`, `scripts/`, workflows) | MIT, Stacklumen LLC | Ours. Published so customers can read exactly what runs in their CI. |
| The rule packs (`rules/`) and their fixtures (`test/fixtures/`) | Relacel Rules Licence, Stacklumen LLC (`rules/LICENSE`) | Written for Relacel from scratch, one pack per language and infrastructure kind. No rule was copied or adapted from any rule repository (see below). Source-available: customers can read every rule that runs in their CI and run it through this Action; nobody may copy them into another product or scanning service. |

## The engines: run, never bundled

The Action does not ship any engine binary. Each run downloads the engine from
its own project's GitHub release, at the version pinned in
`engines.lock.json`, and refuses it unless its SHA-256 matches the pinned one
(digests were checked against GitHub's release-asset digest and, where the
project publishes one, its checksums file). Nothing is taken from an upstream
GitHub Action or a moving tag: in March 2026 a scanner's own GitHub Action
tags were force-pushed to malicious commits and a malicious release was
published for a few hours; a pinned digest refuses exactly that. Because the
binaries are fetched by the customer's runner from the upstream project, this
repository does not redistribute them; `NOTICE` still names them.

| Engine | Version | Licence | Used for | Decision |
| --- | --- | --- | --- | --- |
| OSV-Scanner | 2.7.1 | Apache-2.0 | Dependencies (SCA) and their licences | Running and depending on it is permitted, including commercially. If it were ever bundled, ship its LICENSE and NOTICE. |
| Opengrep | 2.1.0 | LGPL-2.1 | Static analysis (SAST) with our own rules | Run unmodified as a separate program: the LGPL places no terms on our code or rules. We never modify or link it. If it were ever bundled, ship the LGPL text and point to its source at the exact tag. |
| Gitleaks | 8.30.1 | MIT | Secrets in files and history | Permitted. Always run with `--redact=100`. |
| Trivy | 0.77.0 | Apache-2.0 | Terraform, CloudFormation, Kubernetes, Helm, Dockerfiles; container images | Permitted. Pinned to a release well after the March 2026 incident (the 0.69.4 release was malicious, as were the 0.69.5 and 0.69.6 container images; never pin those). Its infrastructure checks are fetched by Trivy itself from its project's published checks bundle (`aquasecurity/trivy-checks`, MIT). |

## Rules NOT used, and why

* **The rule registry of the engine Opengrep forked from.** Its rules are under
  a licence that forbids using them in a product or service that competes with
  that vendor's own. Relacel's Security add-on is such a product. None of its
  rules are used, copied or adapted, and the Action never downloads them
  (`--config` is only ever given our packs or a customer's own files).
* **Opengrep's community rules (`opengrep/opengrep-rules`).** Checked on
  2026-12-15: the repository is the LGPL-2.1 fork of those rules **with the
  "Commons Clause" licence condition**, which withholds the right to "sell" a
  product or service whose value derives substantially from them. That rules
  out the Security add-on. Not used.
* **Any IaC scanner's check library as our own rules.** Trivy's checks run
  inside Trivy, as its own; we do not copy them into our packs.

Customers may run their own rules beside ours (`extra-rules`); what they
choose to run is theirs.

## Data the engines fetch while they run (in the customer's CI)

| Data | Fetched by | Terms | What Relacel keeps, and attribution |
| --- | --- | --- | --- |
| The OSV database (osv.dev), which aggregates the GitHub Advisory Database (CC-BY 4.0), PyPA, Go, RustSec, and others | OSV-Scanner | Per source; most are CC-BY 4.0 or public domain | Advisory ids, a summary line, severity, fixed versions. The Security screen must attribute: "Advisory data from OSV.dev and its sources, including the GitHub Advisory Database (CC-BY 4.0)." |
| Licence data (deps.dev) | OSV-Scanner `--licenses` | deps.dev's terms (its data is offered under CC-BY 4.0) | SPDX licence ids per package. Attribute deps.dev on the licence policy screen. |
| Trivy's vulnerability database | Trivy (images only) | Per source (NVD public domain; vendor feeds under their own terms) | Advisory ids, a title, severity, fixed version. |
| EPSS scores | Relacel's server, from api.first.org | Free to use; FIRST asks that EPSS be cited | The score and percentile per CVE. Attribute "EPSS by FIRST.org" where scores are shown. |

## What leaves the customer's runner

Findings only: rule ids, file paths and line numbers, a hash of each matched
line, package names and versions, advisory ids, licence ids, and per secret its
rule, file, line and a fingerprint of the line with the secret masked. Never a
secret's value (Gitleaks runs with `--redact=100`), never an author or email,
and no source code unless `include-snippets: true` is set.
