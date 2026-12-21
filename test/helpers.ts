/**
 * The fixtures of the tests of redactor.
 *
 * The values of the tests are invented: they are not credentials. They prove that the text
 * that was matched never reaches the output of the tool - not in the report of a scan and not
 * in the refusal of a scan that broke.
 */

import assert from "node:assert/strict"
import { spawnSync } from "node:child_process"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { fileURLToPath } from "node:url"

/** The command line of the redactor under test. */
export const CLI_PATH = fileURLToPath(new URL("../src/cli.js", import.meta.url))

/** A directory that lives until the body is done, and that the body may write into. */
export function withTempDir<T>(prefix: string, body: (dir: string) => T): T {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  try {
    return body(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

/** The answer of the command line of the redactor. */
export function runRedactorCli(args: readonly string[]): {
  status: number | null
  stdout: string
  stderr: string
} {
  const res = spawnSync(process.execPath, [CLI_PATH, ...args], { encoding: "utf8" })
  return { status: res.status, stdout: res.stdout, stderr: res.stderr }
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
