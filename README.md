# @cmoniq/cmoniq-redactor

Scrub secrets and personal data across TypeScript, Python, and bash from one shared rule file — without ever printing the text that matched.

`redactor` holds the shared 5-column TSV rule set (`redact-rules.tsv`) and fail-closed redaction and scanning engine used across the Cmoniq ecosystem. Reports and refusals name the rule, path, and line number — never the matched text.

## Install

```bash
npm install @cmoniq/cmoniq-redactor
```

Requires Node.js >= 20.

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
| `redactTextSafe(text, rulesPath?)` | Fail-closed wrapper returning `[REDACTION FAILED]` and logging the reason via `cmon-logging` when a rule file breaks |
| `redactObject(value, rules?)` | Deeply redact sensitive keys and inline values in structured objects (`[Circular]` past depth 4) |
| `scanText(text, rules?)` | Return `ScanFinding[]` (`{ rule, line }`) without ever returning matched text |
| `loadRedactRules(path?)` | Load and strictly validate the bundled shared rule file (`REDACT_RULES_PATH`) |
| `loadRulesFromFile(path)` | Load and strictly validate any 5-column TSV rule file |
| `isSensitiveKey(key)` | Return `true` when a field key contains a sensitive word or adjacent pair (`api` + `key`, `private` + `key`, etc.) |
| `splitKeyWords(key)` | Split camelCase, snake_case, and kebab-case field keys into lowercase words |
| `REDACTED`, `REDACTION_FAILED` | Standard replacement constants (`"[REDACTED]"`, `"[REDACTION FAILED]"`) |

## CLI

```bash
redactor --help                                    # print CLI usage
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

<!-- generated: public-kit.readme-footer -->
## Documentation

| Document | What's Inside |
| :--- | :--- |
| **[`llms.txt`](llms.txt)** | Compact machine-friendly entry point for coding agents |

## License

> [!NOTE]
> Licensed under **Functional Source License 1.1 (`FSL-1.1-ALv2`)** — 100% readable source running locally on your machine, free for personal and internal work use, converting automatically to Apache-2.0 two years after each release.

---

<p align="center">
  <img src="./assets/cmoniq-wordmark.svg" alt="Cmoniq" height="24" />
  <br />
  <sub>Part of the <strong>Cmoniq</strong> modular AI-engineering toolset &middot; <code>@cmoniq/cmoniq-redactor</code></sub>
</p>
<!-- /generated -->
