# Changelog

All notable changes to `@cmoniq/cmoniq-redactor` are documented in this file.

## 0.2.2 - 2026-12-22

### Changed

- Relicense `@cmoniq/cmoniq-redactor` from FSL-1.1-ALv2 to Apache-2.0 and update package `homepage` to `https://cmoniq.eu/#tools`.
- Add thin GitHub Actions CI workflow (`.github/workflows/ci.yml`) and live npm/CI status badges in `README.md`.

## 0.2.1 - 2026-12-22

### changed

- ship verbatim FSL-1.1-ALv2 LICENSE, align @cmoniq/cmoniq-logging to ^0.5.0, and add GitHub Actions OIDC publish workflow (SRQ-HRN-116, SRQ-HRN-117)

### fixed

- support --version and -V in the redactor CLI (SRQ-HRN-093)

## 0.2.0 - 2026-12-21

### Added

- Shared 5-column TSV secret and personal-data redaction engine (`redactText`, `redactTextSafe`, `redactObject`, `scanText`, `loadRulesFromFile`).
- `redactor scan` CLI for scanning files, directories, and tarballs (`--json`, `--extra-rules`).
- Public Tier 3 library kit (`README.md`, `llms.txt`, and `assets/cmoniq-wordmark.svg`).

### Changed

- Scan findings report rule name, file path, and line number without ever emitting matched sensitive text or raw lines.

### Fixed

- Scoped published npm files to `dist/src` so compiled test fixtures stay out of tarballs.
