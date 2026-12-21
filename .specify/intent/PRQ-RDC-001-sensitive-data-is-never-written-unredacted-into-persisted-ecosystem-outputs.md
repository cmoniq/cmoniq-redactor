---
title: "PRQ-RDC-001 — Sensitive data is never written unredacted into persisted ecosystem outputs"
sidebar_position: 1
description: "redactor redacts sensitive data (secrets and personal data) consistently before tools of simon-workbench persist text or structured fields."
draft_state: ai-generated
---

# PRQ-RDC-001 — Sensitive data is never written unredacted into persisted ecosystem outputs

> **Vision:** [VIS-RDC-001](../vision/VIS-RDC-001-consistent-protection-against-secret-and-personal-data-leaks.md)

## Statement

redactor shall redact sensitive data consistently before tools of simon-workbench persist text or
structured fields.

## Rationale

Redaction originally lived inside cmon-logging as three separate language copies for inline secrets that
drifted apart (Bash handled `TOKEN` and `token`, not `Token`, and overly broad rules hid ordinary prose
like `approval token: the board`). Separating redaction into its own project provides one shared rule
file and one shared example suite covering both secrets and personal data for cmon-logging and any other
tool of simon-workbench.

## Scope

**In scope:** detection and replacement of sensitive data (secrets and personal data) via one shared rule
file across every supported language, verified against one shared example suite, failing closed when the
rule file cannot be read or parsed.

**Out of scope:** replacing proper secret storage or keeping tools from handling sensitive values
unnecessarily (redaction is a safety net, not a license to pass secrets or personal data intentionally).

## Success evidence

Every supported language passes the shared example suite from the single rule file, and an unreadable or
malformed rule file fails closed rather than emitting clear text.

[UC-RDC-001](../use-cases/UC-RDC-001-redact-sensitive-data-consistently-across-every-supported-language.md)
and its system requirements.
