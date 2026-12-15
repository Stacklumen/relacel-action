#!/usr/bin/env node
/* Prints the path of a pinned, verified engine (installs it first). For this repository's own CI and local work. */
import {install} from '../src/install.mjs';

const name = process.argv[2];
if (!name) {
  console.error('usage: node scripts/install-engine.mjs <osv-scanner|opengrep|gitleaks|trivy>');
  process.exit(2);
}
install(name).then((p) => console.log(p), (e) => {
  console.error(e.message);
  process.exit(1);
});
