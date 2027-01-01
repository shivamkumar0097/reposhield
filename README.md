# RepoShield

[![CI](https://github.com/shivamkumar0097/reposhield/actions/workflows/ci.yml/badge.svg)](https://github.com/shivamkumar0097/reposhield/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/@shivamkumar0097/reposhield.svg)](https://www.npmjs.com/package/@shivamkumar0097/reposhield)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Node.js 18+](https://img.shields.io/badge/node-%3E%3D18-5FA04E.svg)](https://nodejs.org)
[![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](package.json)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-informational.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

> Catch leaked secrets, risky code patterns and sensitive files before they reach GitHub.

RepoShield is a **zero-dependency** command line scanner for repositories. It reads your code the way a reviewer would — looking for API keys, private keys, connection strings, dangerous APIs and credential files — and explains every finding with a masked snippet, a rule id and a severity.

It runs anywhere Node.js 18+ runs: your laptop, a pre-commit hook, CI, or GitHub code scanning through SARIF.

## Demo

```text
$ reposhield .

RepoShield v1.0.0 — scanned 3 files in 19ms

.env
  HIGH     1:1      Real environment file committed (sensitive-env-file)
  HIGH     1:15     Secret value in environment file (env-secret-assignment)
           › STRIPE_SECRET=sk_l…k1L2 (32 chars)
  CRITICAL 1:15     Stripe live secret key (stripe-secret-key)
           › STRIPE_SECRET=sk_l…k1L2 (32 chars)
src/config.js
  CRITICAL 1:24     AWS access key ID (aws-access-key-id)
           › export const awsKey = 'AKIA…TUVW (20 chars)'
  HIGH     2:20     Database connection string with credentials (database-uri-credentials)
           › export const db = 'post…Yh1@ (44 chars)db.acme.app/prod'
src/run.js
  MEDIUM   1:30     Dynamic code evaluation with eval() (eval-call)
           › export const run = (code) => eval(code)

Found 6 issues: 2 critical, 3 high, 1 medium
Fail threshold: high — failing this run
```

Secrets are **masked in every output format** — terminal, JSON and SARIF — so CI logs never become a second leak.

## Why another scanner?

- **Zero dependencies.** No install tree, no audit noise. Only Node.js built-ins.
- **49 rules across three categories:** 28 secret detectors, 11 risky-code patterns, 10 sensitive-file checks.
- **Low-noise secret detection.** High-confidence provider patterns plus entropy checks and placeholder filtering (`your_api_key_here`, `changeme`, `process.env.*` and similar are ignored).
- **Git-aware file selection.** Honours `.gitignore`, `.reposhieldignore`, skips `node_modules`, build output, lockfiles, minified/generated bundles, binary files and oversized files.
- **Mobile-build aware.** Capacitor's synced web assets (`android/app/src/main/assets/public`, `ios/App/App/public`) are skipped so copied vendor bundles do not produce noise.
- **`--staged` mode.** Scan only what is staged for commit — perfect for pre-commit hooks.
- **Three outputs.** Colour terminal report, JSON for scripts, SARIF 2.1.0 for GitHub code scanning.
- **CI gate built in.** Exit code 1 when findings reach your `--fail-on` threshold (default: `high`).

## Quick start

```bash
# run instantly with npx — nothing to install
npx @shivamkumar0097/reposhield .

# or install the `reposhield` command globally
npm install -g @shivamkumar0097/reposhield
reposhield .
```

Or run straight from source:

```bash
git clone https://github.com/shivamkumar0097/reposhield.git
cd reposhield
node bin/reposhield.js .
```

## Usage

```text
reposhield [path] [options]
```

| Option | Description |
| --- | --- |
| `-f, --format <pretty\|json\|sarif>` | Output format (default: `pretty`) |
| `-o, --output <file>` | Write the report to a file (e.g. `reposhield.sarif`) |
| `--severity <level>` | Minimum severity to report: `low`, `medium`, `high`, `critical` (default: `low`) |
| `--fail-on <level\|never>` | Exit 1 when findings at or above this level exist (default: `high`) |
| `--exclude <glob>` | Extra ignore pattern, repeatable or comma-separated |
| `--ignore-rule <id>` | Disable a rule by id, repeatable or comma-separated |
| `--category <list>` | Categories to scan: `secret`, `code`, `file` (default: all) |
| `--max-file-size <kb>` | Skip files larger than this size (default: `1024`) |
| `--staged` | Only scan files staged in git |
| `--config <file>` | Use a specific config file |
| `--no-config` | Ignore `.reposhieldrc.json` |
| `--no-color` | Disable coloured output |
| `--list-rules` | Print every rule with id, category and severity |
| `-V, --version` | Print version |
| `-h, --help` | Show help |

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Clean, or all findings are below the fail threshold |
| `1` | At least one finding at or above `--fail-on` |
| `2` | Invalid usage, config error or runtime error |

### Examples

```bash
# fail CI on high or critical findings
reposhield .

# produce a SARIF file for GitHub code scanning
reposhield . --format sarif --output reposhield.sarif

# only inspect files you are about to commit
reposhield . --staged

# review findings without failing the build
reposhield . --fail-on never

# scan secrets and sensitive files only, from high severity up
reposhield . --category secret,file --severity high

# inspect what RepoShield can detect
reposhield --list-rules
```

### Pre-commit hook

`.git/hooks/pre-commit` (make it executable with `chmod +x .git/hooks/pre-commit`):

```bash
#!/bin/sh
reposhield . --staged --fail-on high
```

If `reposhield` is not linked globally, point at the checkout instead:

```bash
#!/bin/sh
node /path/to/reposhield/bin/reposhield.js . --staged --fail-on high
```

## GitHub Action

RepoShield ships as a composite action. Example workflow in any repository:

```yaml
name: Security scan

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  reposhield:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - name: Run RepoShield
        uses: shivamkumar0097/reposhield@v1
        with:
          format: sarif
          output: reposhield.sarif
          fail-on: high
      - name: Upload SARIF to GitHub code scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: reposhield.sarif
          category: reposhield
```

Action inputs: `path`, `format`, `output`, `fail-on`, `severity`, `exclude`, `args`. Output: `exit-code`.

With SARIF uploaded, findings show up in the repository's **Security → Code scanning alerts** with severity, rule description and the masked evidence line.

## Configuration

Create `.reposhieldrc.json` in the repository root:

```json
{
  "exclude": ["fixtures/**", "scripts/seed-demo.js"],
  "ignoreRules": ["plain-http-url"],
  "categories": ["secret", "code", "file"],
  "severity": "low",
  "failOn": "high",
  "maxFileSize": 1048576,
  "color": true
}
```

CLI flags override the config file. Use `--no-config` to bypass it.

### Ignore files

- `.gitignore` is respected automatically.
- `.reposhieldignore` uses the same syntax (`*`, `**`, `?`, `dir/`, `!negation`) for scanner-only ignores — useful for test fixtures.
- `--exclude` patterns are appended on top.

Always skipped: `.git`, `node_modules`, `dist`, `build`, `coverage`, lockfiles, minified/generated `.js`/`.css` bundles, Capacitor synced asset folders (`android/app/src/main/assets/public`, `ios/App/App/public`), source maps, binary files and files larger than `maxFileSize`.

## Rules

Run `reposhield --list-rules` for the full list. Highlights:

| Category | Count | Examples |
| --- | --- | --- |
| `secret` | 28 | AWS keys, GitHub/GitLab/npm/PyPI tokens, Stripe live keys, Slack and Discord webhooks, private key blocks, JWTs, OpenAI/Anthropic/Groq/OpenRouter keys, database URIs with credentials, bearer tokens, generic high-entropy assignments |
| `code` | 11 | `eval`, `new Function`, `document.write`, `innerHTML` assignment, XSS-prone HTML injection, disabled TLS verification, SQL concatenation, predictable random tokens, plain HTTP URLs |
| `file` | 10 | Real `.env` files, private key and SSH key files, `.npmrc` with registry tokens, `.netrc`, `.git-credentials`, service account JSON, `.pypirc`, Terraform state |

### How false positives are reduced

- Provider rules use anchored prefixes and exact lengths (for example GitHub tokens are `ghp_`/`gho_`/`ghs_` plus 36 characters).
- Generic rules require enough Shannon entropy and at least 12 characters.
- Placeholder values (`your_key`, `example`, `changeme`, `dummy`, `process.env.X`, repeated characters) are skipped.
- Code rules skip comment lines and restrict some rules to source extensions.
- Secrets are masked before any reporter runs.

## Project structure

```text
reposhield/
├── bin/reposhield.js          CLI entry point
├── src/
│   ├── cli.js                 Argument parsing, config merge, exit codes
│   ├── scanner.js             File walker + rule engine
│   ├── config.js              Config defaults and validation
│   ├── ignore.js              Gitignore-style glob matcher
│   ├── entropy.js             Shannon entropy
│   ├── utils.js               Masking, placeholder checks, severity helpers
│   ├── rules/
│   │   ├── secrets.js         28 secret detectors
│   │   ├── patterns.js        11 risky-code rules
│   │   └── files.js           10 sensitive-file checks
│   └── reporters/
│       ├── pretty.js          Terminal report
│       ├── json.js            Machine-readable report
│       └── sarif.js           SARIF 2.1.0 report
├── test/                      node:test suite (26 tests)
├── action.yml                 Composite GitHub Action
└── .github/workflows/         CI + security scanning workflow
```

## Development

```bash
npm test          # node:test suite
npm run scan      # run RepoShield on itself
```

Tests cover the entropy and masking helpers, glob matching (including generated asset folders and minified bundles), scanner behaviour (secrets, entropy, placeholders, file rules, ignore handling, masking), all three reporters, and the CLI end-to-end including `--staged` against a temporary git repository.

## Limitations

- RepoShield scans the **current working tree**. It does not rewrite or analyse full git history; if a secret was committed and deleted, rotate the credential and consider a history scanner as well.
- Detection is rule and entropy based. It favours high-confidence patterns, so unusual custom credential formats may be missed.
- Binaries, lockfiles and minified bundles are skipped by design.

## Roadmap

- [ ] Git history scanning (`--history`)
- [ ] Baseline file so existing findings can be accepted and only new ones fail CI
- [ ] Custom rules via config
- [ ] VS Code extension and problem matcher output
- [x] Publish to npm (`npx @shivamkumar0097/reposhield`)

## License

[MIT](LICENSE) © Shivam Kumar
