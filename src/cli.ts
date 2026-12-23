#!/usr/bin/env node
import { readFileSync, realpathSync } from "node:fs"
import { dirname, resolve } from "node:path"
import { fileURLToPath, pathToFileURL } from "node:url"
import {
  loadRedactRules,
  loadRulesFromFile,
  redactText,
  type RedactRule,
  type ScanFinding,
} from "./index.js"
import { parseArgs, type ParsedScanArgs } from "./cli-args.js"
import { scrubFallbackText } from "./fallback-scrub.js"
import { scanPath } from "./scan.js"
import { scanTarball } from "./scan-tarball.js"
import { RefusalError, refusalMessage } from "./refusal-message.js"

const HELP_TEXT = [
  "Usage:",
  "  redactor --help | -h",
  "  redactor --version | -V",
  "  redactor scan [paths...] [--tarball <file.tgz>] [--extra-rules <rules.tsv>] [--json]",
  "",
  "Options:",
  "  --tarball <file.tgz>       Inspect a gzipped tar archive",
  "  --extra-rules <rules.tsv>  Load additional 5-column TSV rules (repeatable)",
  "  --json                     Print machine-readable JSON report to stdout",
  "  -h, --help                 Show this help message",
  "  -V, --version              Show the package version",
  "",
  "Exit codes:",
  "  0  Clean (no findings)",
  "  1  Findings detected",
  "  2  Usage, input, or rule-loading error (fail-closed)",
  "",
].join("\n")

/** Reads the shared rule file and every rule file that the command line names. */
function loadAllRules(extraRulePaths: readonly string[]): RedactRule[] {
  const rules = loadRedactRules()
  for (const rulePath of extraRulePaths) {
    rules.push(...loadRulesFromFile(rulePath))
  }
  return rules
}

function printReport(
  json: boolean,
  scannedFiles: number,
  findings: readonly ScanFinding[],
  rules: readonly RedactRule[],
): void {
  const ok = findings.length === 0
  const safeFindings = findings.map((finding) =>
    finding.path === undefined
      ? finding
      : { ...finding, path: hideSensitiveData(finding.path, rules) },
  )
  if (json) {
    process.stdout.write(`${JSON.stringify({ ok, scannedFiles, findings: safeFindings })}\n`)
    return
  }
  if (ok) {
    process.stdout.write(`clean: scanned ${scannedFiles} file(s), 0 findings\n`)
    return
  }
  for (const finding of safeFindings) {
    process.stdout.write(`${finding.path ?? "<text>"}:${finding.line}: ${finding.rule}\n`)
  }
  process.stdout.write(`found ${safeFindings.length} finding(s) in ${scannedFiles} scanned file(s)\n`)
}

/**
 * The text of a refusal with the sensitive data of the machine hidden.
 *
 * A word of the command line or a path can hold a secret that was given by mistake, and the
 * answer of the tool quotes it. The text is scrubbed with the shared rule file before it is
 * written; if the shared rule file itself broke, the built-in fallback scrubber still hides
 * common credential formats while keeping structural refusal diagnostics readable.
 */
function hideSensitiveData(text: string, rules?: readonly RedactRule[]): string {
  try {
    return redactText(text, rules ?? loadRedactRules())
  } catch {
    return scrubFallbackText(text)
  }
}

/**
 * Writes the refusal of a step that broke to the error output.
 *
 * A refusal of the library is written as it is - its verdict is already the first line of it.
 * Any other error is wrapped in a refusal that names the cause and the way back.
 */
function reportFailure(error: unknown, rules?: readonly RedactRule[]): void {
  const message = error instanceof Error ? error.message : String(error)
  const text =
    error instanceof RefusalError
      ? message
      : refusalMessage({
          verdict: "ERROR: the scan did not run.",
          cause: message,
          wayOut: "Run: redactor --help",
        })
  process.stderr.write(`${hideSensitiveData(text, rules)}\n`)
}

function packageVersion(): string {
  const manifestPath = resolve(dirname(fileURLToPath(import.meta.url)), "../../package.json")
  const parsed = JSON.parse(readFileSync(manifestPath, "utf8")) as { version?: unknown }
  return typeof parsed.version === "string" && parsed.version.trim() !== "" ? parsed.version.trim() : "0.0.0"
}

export function runCli(argv: readonly string[]): number {
  let parsed: ParsedScanArgs
  try {
    parsed = parseArgs(argv)
  } catch (error) {
    reportFailure(error)
    return 2
  }

  if (parsed.help) {
    process.stdout.write(HELP_TEXT)
    return 0
  }
  if (parsed.version) {
    process.stdout.write(`${packageVersion()}\n`)
    return 0
  }

  let rules: RedactRule[] | undefined
  try {
    rules = loadAllRules(parsed.extraRules)
    let scannedFiles = 0
    const findings: ScanFinding[] = []

    for (const targetPath of parsed.paths) {
      const result = scanPath(targetPath, rules)
      scannedFiles += result.scannedFiles
      findings.push(...result.findings)
    }
    for (const tarballPath of parsed.tarballs) {
      const result = scanTarball(tarballPath, rules)
      scannedFiles += result.scannedFiles
      findings.push(...result.findings)
    }

    printReport(parsed.json, scannedFiles, findings, rules)
    return findings.length === 0 ? 0 : 1
  } catch (error) {
    reportFailure(error, rules)
    return 2
  }
}

function isDirectInvocation(): boolean {
  const entry = process.argv[1]
  if (!entry) return false
  try {
    return import.meta.url === pathToFileURL(realpathSync(entry)).href
  } catch {
    return false
  }
}

if (isDirectInvocation()) {
  process.exitCode = runCli(process.argv.slice(2))
}
