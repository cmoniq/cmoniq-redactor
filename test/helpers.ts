/**
 * The fixtures of the tests of redactor.
 *
 * The values of the tests are invented: they are not credentials. They prove that the text
 * that was matched never reaches the output of the tool - not in the report of a scan and not
 * in the refusal of a scan that broke.
 */

import assert from "node:assert/strict"
import { spawnSync } from "node:child_process"
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"
import { runCli } from "../src/cli.js"

/** The command line of the redactor under test. */
export const CLI_PATH = fileURLToPath(new URL("../src/cli.js", import.meta.url))

/**
 * The root of the cmon-logging package that the redactor depends on.
 *
 * The package is a workspace sibling in the monorepo and an installed dependency in a published
 * install; its root is the directory that holds its package.json, found by walking up from the
 * module that was resolved.
 */
export function cmonLoggingRoot(): string {
  let root = dirname(fileURLToPath(import.meta.resolve("@cmoniq/cmoniq-logging")))
  while (!existsSync(join(root, "package.json"))) root = dirname(root)
  return root
}

/**
 * The shared example suite: the inputs and the text that every language writes for them.
 *
 * The suite lives with the source of cmon-logging, so a published install of the redactor alone
 * does not carry it; the suite is then empty and the test that reads it says so.
 */
export function sharedExamples(): { input: string; expected: string }[] {
  const suitePath = join(cmonLoggingRoot(), "test", "redact-examples.tsv")
  if (!existsSync(suitePath)) return []
  return readFileSync(suitePath, "utf8")
    .split("\n")
    .filter((line) => line.trim() !== "" && !line.startsWith("#"))
    .map((line) => {
      const [input, expected] = line.split("\t")
      return { input, expected }
    })
}

/** A directory that lives until the body is done, and that the body may write into. */
export function withTempDir<T>(prefix: string, body: (dir: string) => T): T {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  try {
    return body(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

/** Runs the built CLI binary in a child process (for real entrypoint checks). */
export function runRedactorCliSubprocess(args: readonly string[]): {
  status: number | null
  stdout: string
  stderr: string
} {
  const res = spawnSync(process.execPath, [CLI_PATH, ...args], { encoding: "utf8" })
  return { status: res.status, stdout: res.stdout, stderr: res.stderr }
}

/** The answer of the command line of the redactor (synchronous in-process dispatch). */
export function runRedactorCli(args: readonly string[]): {
  status: number | null
  stdout: string
  stderr: string
} {
  const origOut = process.stdout.write.bind(process.stdout)
  const origErr = process.stderr.write.bind(process.stderr)
  let stdout = ""
  let stderr = ""
  process.stdout.write = ((chunk: string | Uint8Array): boolean => {
    stdout += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8")
    return true
  }) as typeof process.stdout.write
  process.stderr.write = ((chunk: string | Uint8Array): boolean => {
    stderr += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8")
    return true
  }) as typeof process.stderr.write
  try {
    const status = runCli(args)
    return { status, stdout, stderr }
  } finally {
    process.stdout.write = origOut
    process.stderr.write = origErr
  }
}

/** The message of the error that a call was expected to raise. */
export function errorMessageOf(body: () => unknown): string {
  try {
    body()
  } catch (error) {
    return error instanceof Error ? error.message : String(error)
  }
  assert.fail("the call was expected to fail")
}
