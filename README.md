<!-- generated: public-kit.readme-header -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/lockup-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./assets/lockup-light.svg" />
    <img src="./assets/lockup-light.svg" alt="redactor by Cmoniq — Deterministic secret and personal-data redaction engine and rule set" width="760" height="110" />
  </picture>
</p>

<p align="center"><strong>Scrub secrets and personal data across TypeScript, Python, and bash from one shared rule file — without ever printing the text that matched.</strong></p>

<p align="center">
  <a href="https://www.npmjs.com/package/@cmoniq/cmoniq-redactor"><img src="https://img.shields.io/npm/v/%40cmoniq%2Fcmoniq-redactor?style=flat-square&amp;color=0EB39C&amp;label=npm" alt="npm version" /></a>
  &nbsp;
  <a href="https://github.com/cmoniq/cmoniq-redactor/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/cmoniq/cmoniq-redactor/ci.yml?branch=main&amp;style=flat-square&amp;label=CI" alt="CI status" /></a>
</p>

<p align="center">
  <a href="llms.txt"><strong><code>llms.txt</code> (For Agents)</strong></a>
</p>
<!-- /generated -->

---

`redactor` holds the shared 5-column TSV rule set (`redact-rules.tsv`) and fail-closed redaction and scanning engine used across the Cmoniq ecosystem. Reports and refusals name the rule, path, and line number — never the matched text.

## Install

```bash
npm install @cmoniq/cmoniq-redactor
```

Requires Node.js >= 22.

## Usage

```ts
import { redactObject, redactText, redactTextSafe, scanText } from "@cmoniq/cmoniq-redactor"

const cleaned = redactText(rawLine)
const safe = redactTextSafe(rawLine) // returns "[REDACTION FAILED]" and logs via cmon-logging if rules break
const sanitized = redactObject(payload)
const findings = scanText(rawLine) // [{ rule, line }] — never includes matched values
```

## API

| Export | Purpose |
| :--- | :--- |
| `redactText(text, rules?)` | Redact private keys and every pattern in the shared rule file with `[REDACTED]` |
| `redactTextSafe(text, rulesPath?, refusalLogger?)` | Fail-closed wrapper returning `[REDACTION FAILED]` and logging the reason via `cmon-logging` when a rule file breaks; `refusalLogger` writes the refusal somewhere else |
| `redactObject(value, rules?)` | Deeply redact sensitive keys and inline values in structured objects (`[Circular]` at depth 4 and deeper); a `Map` becomes a plain object and a `Set` an array |
| `scanText(text, rules?)` | Return `ScanFinding[]` (`{ rule, line }`) without ever returning matched text |
| `loadRedactRules(path?)` | Load and strictly validate the bundled shared rule file (`REDACT_RULES_PATH`) |
| `loadRulesFromFile(path)` | Load and strictly validate any 5-column TSV rule file |
| `countGroups(pattern)` | Count capturing groups in a rule regex pattern: a `(` inside `[...]` and a non-capturing or lookbehind group do not count, a named group does |
| `isSensitiveKey(key)` | Return `true` when a field key contains a sensitive word or adjacent pair (`api` + `key`, `private` + `key`, etc.) |
| `splitKeyWords(key)` | Split camelCase, snake_case, and kebab-case field keys into lowercase words |
| `REDACT_RULES_PATH` | Absolute path to the shared `redact-rules.tsv` rule file |
| `REDACTED`, `REDACTION_FAILED` | Standard replacement constants (`"[REDACTED]"`, `"[REDACTION FAILED]"`) |

## CLI

```bash
redactor --help                                    # print CLI usage
redactor --version                                 # print the package version (-V)
redactor scan ./src                                # scan a directory or file
redactor scan ./src --json                         # emit machine-readable JSON on stdout
redactor scan --tarball ./package.tgz              # scan files inside a gzipped tarball
redactor scan ./src --extra-rules ./private.tsv    # merge extra 5-column TSV rules (repeatable)
```

| Exit code | Meaning |
| :--- | :--- |
| `0` | Clean — no findings |
| `1` | Findings detected |
| `2` | Fail-closed error (invalid CLI usage, unreadable input, or invalid rule file) |

## Shared rule file (`redact-rules.tsv`)

Each non-comment line holds five tab-separated columns: `name`, `flags` (`-` or `i`), `before`, `secret`, and `after`. Matches are replaced with `before + [REDACTED] + after`. Patterns stick to the portable ERE subset shared by JavaScript, Python, and GNU `sed -E`, and any unreadable or malformed rule file fails closed with the file path, line number, and rule name.

TypeScript, Python and bash read this one file and write the same text for it, so the columns keep two rules: the `secret` column holds one pattern — an alternation in it is written inside a group — and no column holds a `(?)` group, which GNU `sed -E` cannot compile.

<!-- generated: public-kit.readme-footer -->
## Documentation

| Document | What's Inside |
| :--- | :--- |
| **[`llms.txt`](llms.txt)** | Compact machine-friendly entry point for coding agents |

## License

> [!NOTE]
> Licensed under **Apache License 2.0 (`Apache-2.0`)** — free, local, open source software running on your machine.

---

<p align="center">
  <img src="./assets/cmoniq-wordmark.svg" alt="Cmoniq" height="24" />
  <br />
  <sub>Part of the <strong>Cmoniq</strong> modular AI-engineering toolset &middot; <code>@cmoniq/cmoniq-redactor</code></sub>
</p>
<!-- /generated -->
