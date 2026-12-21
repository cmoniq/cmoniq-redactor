/**
 * scan-tarball.ts - the scan of a packed archive.
 *
 * An archive is the exact shape of a published package, so it is unpacked into a temporary
 * directory and every file of it is scanned; the temporary directory is removed afterwards,
 * even when the scan broke.
 */

import { execFileSync } from "node:child_process"
import { chmodSync, mkdtempSync, readdirSync, rmSync, statSync, type Stats } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { redactText, type RedactRule } from "./index.js"
import { scanPath, type ScanSummary } from "./scan.js"
import { refusalError } from "./refusal-message.js"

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

/** The refusal of an archive that the file system could not read. */
function unreadableTarballRefusal(path: string, reason: string): Error {
  return refusalError({
    verdict: "ERROR: the tarball was not inspected.",
    cause: `The archive ${path} could not be read: ${reason}`,
    wayOut: "Run: redactor scan --tarball <file.tgz>",
    rule: "SRQ-RDC-003 in .specify/system-requirements/redactor.md",
  })
}

/** Makes the files of a directory writable, so that the removal of the directory can succeed. */
function makeTreeWritable(dirPath: string): void {
  try {
    chmodSync(dirPath, 0o700)
    for (const entry of readdirSync(dirPath, { withFileTypes: true })) {
      if (entry.isDirectory()) makeTreeWritable(join(dirPath, entry.name))
    }
  } catch {
    // Best-effort cleanup fallback before final rmSync.
  }
}

/**
 * Removes the temporary directory of a scan, even when the files in it are read-only.
 *
 * The removal never throws: a failure of the cleanup must not replace the answer of the scan
 * with the answer of the cleanup.
 */
function removeTree(dirPath: string): void {
  try {
    rmSync(dirPath, { recursive: true, force: true })
    return
  } catch {
    makeTreeWritable(dirPath)
  }
  try {
    rmSync(dirPath, { recursive: true, force: true })
  } catch {
    // The temporary directory stays behind - the scan has already answered.
  }
}

/** Extracts a `.tgz` archive into a temporary directory, scans every entry, and always cleans up. */
export function scanTarball(tarballPath: string, rules: readonly RedactRule[]): ScanSummary {
  let stat: Stats
  try {
    stat = statSync(tarballPath)
  } catch (error) {
    throw unreadableTarballRefusal(fsPath(error, tarballPath), fsReason(error))
  }
  if (!stat.isFile()) {
    throw refusalError({
      verdict: "ERROR: the tarball was not inspected.",
      cause: `The path ${tarballPath} is not a regular file.`,
      wayOut: "Run: redactor scan --tarball <file.tgz>",
      rule: "SRQ-RDC-003 in .specify/system-requirements/redactor.md",
    })
  }

  const tmpDir = mkdtempSync(join(tmpdir(), "redactor-tar-"))
  try {
    try {
      execFileSync("tar", ["-xzf", tarballPath, "-C", tmpDir], { stdio: "pipe" })
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error)
      throw refusalError({
        verdict: "ERROR: the tarball was not inspected.",
        // The answer of the tool is unredacted text of the machine - it is scrubbed before it is quoted.
        cause: `The archive ${tarballPath} could not be read: ${redactText(detail, rules)}`,
        wayOut: "Run: redactor scan --tarball <file.tgz>",
        rule: "SRQ-RDC-003 in .specify/system-requirements/redactor.md",
      })
    }
    // Tarballs represent exact publish artifacts, so inspect every packed directory including bundled ones.
    return scanPath(tmpDir, rules, { skipIgnoredDirs: false, displayBaseDir: tmpDir })
  } finally {
    removeTree(tmpDir)
  }
}
