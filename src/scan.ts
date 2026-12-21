import {
  closeSync,
  openSync,
  readFileSync,
  readSync,
  readdirSync,
  statSync,
  type Stats,
} from "node:fs"
import { basename, join, relative, sep } from "node:path"
import { scanText, type RedactRule, type ScanFinding } from "./index.js"
import { RefusalError, refusalError } from "./refusal-message.js"

const BINARY_PROBE_BYTES = 8192
const IGNORED_DIRS: ReadonlySet<string> = new Set([".git", "node_modules"])
const ALLOWED_ENV_FILES: ReadonlySet<string> = new Set([".env.example", ".env.template"])
const FORBIDDEN_EXACT_NAMES: ReadonlySet<string> = new Set([".env", "id_rsa", "id_ed25519", ".npmrc"])

export interface ScanSummary {
  readonly scannedFiles: number
  readonly findings: ScanFinding[]
}

export interface ScanPathOptions {
  readonly skipIgnoredDirs?: boolean
  readonly displayBaseDir?: string
}

/** Returns true when a path's basename is a forbidden credential or secret file (SRQ-RDC-003). */
function isForbiddenFilename(filePath: string): boolean {
  const name = basename(filePath)
  if (FORBIDDEN_EXACT_NAMES.has(name)) return true
  if (name.startsWith(".env.") && !ALLOWED_ENV_FILES.has(name)) return true
  if (name.endsWith(".pem") || name.endsWith(".key")) return true
  return false
}

/** Returns true when the first 8 KiB of a file contain a NUL byte. */
function isBinaryFile(filePath: string): boolean {
  const fd = openSync(filePath, "r")
  try {
    const buffer = Buffer.allocUnsafe(BINARY_PROBE_BYTES)
    const bytesRead = readSync(fd, buffer, 0, BINARY_PROBE_BYTES, 0)
    return buffer.subarray(0, bytesRead).includes(0)
  } finally {
    closeSync(fd)
  }
}

function toPosixPath(filePath: string): string {
  return sep === "/" ? filePath : filePath.split(sep).join("/")
}

function formatDisplayPath(filePath: string, displayBaseDir?: string): string {
  if (displayBaseDir === undefined) return toPosixPath(filePath)
  return toPosixPath(relative(displayBaseDir, filePath))
}

/** Scans a single file for forbidden filenames and sensitive text patterns without returning matched values. */
function scanFile(
  filePath: string,
  displayPath: string,
  rules: readonly RedactRule[],
): { scanned: boolean; findings: ScanFinding[] } {
  const findings: ScanFinding[] = []
  const forbidden = isForbiddenFilename(displayPath)
  if (forbidden) {
    findings.push({ rule: "forbidden-file", line: 0, path: displayPath })
  }
  if (isBinaryFile(filePath)) {
    return { scanned: forbidden, findings }
  }
  const text = readFileSync(filePath, "utf8")
  for (const match of scanText(text, rules)) {
    findings.push({ rule: match.rule, line: match.line, path: displayPath })
  }
  return { scanned: true, findings }
}

/**
 * The reason of a file system error, without the path that was read.
 *
 * The message of the file system ends with the path that was read and the call that read it;
 * the refusal names the path on its own, so the reason is all that is left of it.
 */
function fsReason(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error)
  return message.replace(/^[A-Z]+: /, "").replace(/, [a-z]+ '[^']*'$/, "")
}

/** The path that a file system error names. */
function fsPath(error: unknown, fallback: string): string {
  const path = error instanceof Error ? (error as NodeJS.ErrnoException).path : undefined
  return typeof path === "string" && path.length > 0 ? path : fallback
}

/** The refusal of a path that the file system could not read. */
function unreadablePathRefusal(path: string, reason: string): RefusalError {
  return refusalError({
    verdict: "ERROR: the path was not scanned.",
    cause: `The path ${path} could not be read: ${reason}`,
    wayOut: "Run: redactor scan <path>",
    rule: "SRQ-RDC-003 in .specify/system-requirements/redactor.md",
  })
}

/** The refusal of an archive that the file system could not read. */
function unreadableTarballRefusal(path: string, reason: string): RefusalError {
  return refusalError({
    verdict: "ERROR: the tarball was not inspected.",
    cause: `The archive ${path} could not be read: ${reason}`,
    wayOut: "Run: redactor scan --tarball <file.tgz>",
    rule: "SRQ-RDC-003 in .specify/system-requirements/redactor.md",
  })
}

/** Recursively scans a file or directory, skipping `.git` and `node_modules` by default. */
export function scanPath(
  targetPath: string,
  rules: readonly RedactRule[],
  options: ScanPathOptions = {},
): ScanSummary {
  const skipIgnoredDirs = options.skipIgnoredDirs ?? true
  let stat: Stats
  try {
    stat = statSync(targetPath)
  } catch (error) {
    throw unreadablePathRefusal(fsPath(error, targetPath), fsReason(error))
  }
  if (stat.isFile()) {
    const displayPath = formatDisplayPath(targetPath, options.displayBaseDir)
    try {
      const result = scanFile(targetPath, displayPath, rules)
      return { scannedFiles: result.scanned ? 1 : 0, findings: result.findings }
    } catch (error) {
      if (error instanceof RefusalError) throw error
      throw unreadablePathRefusal(fsPath(error, targetPath), fsReason(error))
    }
  }
  if (!stat.isDirectory()) {
    throw refusalError({
      verdict: "ERROR: the path was not scanned.",
      cause: `The path ${targetPath} is neither a file nor a directory.`,
      wayOut: "Run: redactor scan <path>",
      rule: "SRQ-RDC-003 in .specify/system-requirements/redactor.md",
    })
  }

  let scannedFiles = 0
  const findings: ScanFinding[] = []

  const walk = (dirPath: string): void => {
    const entries = readdirSync(dirPath, { withFileTypes: true }).sort((a, b) =>
      a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
    )
    for (const entry of entries) {
      const entryPath = join(dirPath, entry.name)
      if (entry.isDirectory()) {
        if (skipIgnoredDirs && IGNORED_DIRS.has(entry.name)) continue
        walk(entryPath)
      } else if (entry.isFile()) {
        const displayPath = formatDisplayPath(entryPath, options.displayBaseDir)
        const result = scanFile(entryPath, displayPath, rules)
        if (result.scanned) scannedFiles += 1
        findings.push(...result.findings)
      }
    }
  }

  try {
    walk(targetPath)
  } catch (error) {
    if (error instanceof RefusalError) throw error
    throw unreadablePathRefusal(fsPath(error, targetPath), fsReason(error))
  }
  return { scannedFiles, findings }
}
