# Changelog

All notable changes to `@cmoniq/cmoniq-redactor` are documented in this file.

## 0.2.0 - 2026-12-21

### Added

- Shared 5-column TSV secret and personal-data redaction engine (`redactText`, `redactTextSafe`, `redactObject`, `scanText`, `loadRulesFromFile`).
- `redactor scan` CLI for scanning files, directories, and tarballs (`--json`, `--extra-rules`).
- Public Tier 3 library kit (`README.md`, `llms.txt`, and `assets/cmoniq-wordmark.svg`).

### Changed

- Scan findings report rule name, file path, and line number without ever emitting matched sensitive text or raw lines.

### Fixed

- Scoped published npm files to `dist/src` so compiled test fixtures stay out of tarballs.
