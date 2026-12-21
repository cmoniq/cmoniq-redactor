---
title: "UC-RDC-001 — Redact sensitive data consistently across every supported language"
sidebar_position: 1
description: "Redact sensitive data consistently across every supported language"
draft_state: ai-generated
---

# UC-RDC-001 — Redact sensitive data consistently across every supported language

> **Status:** Partly built. Inline-secret redaction and fail-closed checks pass across TypeScript, Python, and Bash; the scan of a path and of a tarball runs in TypeScript only.
>
> **Required by:** [PRQ-RDC-001](../intent/PRQ-RDC-001-sensitive-data-is-never-written-unredacted-into-persisted-ecosystem-outputs.md)
>
> **Realised by:** `../redactor/redact-rules.tsv`, `../redactor/src/index.ts`, `../redactor/src/rules.ts`, `../redactor/src/refusal-message.ts`, `../redactor/src/scan.ts`, `../redactor/src/scan-tarball.ts`, `../redactor/src/cli.ts`, `../redactor/src/cli-args.ts`, `../cmon-logging/src/redact.ts`, `../cmon-logging/python/src/cmon_logging/redact.py`, `../../03_tools/lib/lib/cmon_logging_formatters.sh` *(until physically extracted into its own package)*

## Story

A tool writes a log line, error message, or archive containing an upstream error with an API key or a
personal email or phone number. redactor scrubs the sensitive data to `[REDACTED]` using the same rule
set whether the tool runs in TypeScript, Python, or Bash.

Before a release, the developer runs `redactor scan` on the workspace or the package, and redactor names
every sensitive-data match and every forbidden filename of the scanned item, without writing the value
that the rule matched.

## Actors

a tool of simon-workbench (primary) · the developer (stakeholder: sensitive data stays out of persisted text and out of the release package)

## Trigger

A tool passes a text or a structured value through redactor before persisting output; the developer runs `redactor scan` on a path or a tarball.

## Precondition

The shared rule file is available to redactor.

## Basic flow

1. The tool passes a text or a structured value through redactor before writing it.
2. redactor loads the shared rule file.
3. redactor writes `[REDACTED]` in place of every value that matches a pattern of the shared rule file and in place of the value of every field whose key names a secret or a personal datum, and returns the safe output.
4. The developer runs `redactor scan` on a path or a tarball.
5. redactor reads the shared rule file and every `--extra-rules` file in the same TSV format, and writes one finding for every rule that matches a line of the scanned item and one finding for every forbidden filename, naming the rule name, the path of the scanned item and the line number of the match.

## Alternative flows

- **2a. IF redactor cannot read or parse the shared rule file, THEN redactor shall refuse the rule file with an error that names the rule file, the line and the rule, or redactor shall write `[REDACTION FAILED]` in place of the whole text and shall write no unredacted text.**
- **4a. IF the command line names an unknown option or names no input, THEN redactor shall exit with code 2 and write a refusal that names the unknown option or the missing input.**

## Postconditions

**After success:** no sensitive data appears in the output. **After failure:** redactor writes no unredacted text.

## Acceptance criteria

`../cmon-logging/test/redact-rules.test.ts`, `../cmon-logging/test/redact-examples.tsv`, and `../cmon-logging/python/tests/test_redact_rules.py` verify every shared example across TypeScript, Python, and Bash, plus broken/missing rule-file refusal.

`../redactor/test/scan.test.ts` and `../redactor/test/refusal-messages.test.ts` verify the scan of a path and of a tarball: every finding names the rule, the path and the line, the report holds no matched secret value, no matched personal datum and no raw line, and a broken command line or rule file exits with code 2.
