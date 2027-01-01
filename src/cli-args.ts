/**
 * cli-args.ts - the command line of redactor and the refusals of a command line that it does not
 * understand.
 *
 * The parsing is one thing and the run of the scan is another, so that a file holds one thing.
 */

import { RefusalError, refusalMessage } from "./refusal-message.js"

/** The commands of the command line of redactor. */
const COMMANDS = ["scan"]

/** The flags of the command "scan". */
const SCAN_FLAGS = ["--tarball", "--extra-rules", "--json"]

/** The file that each flag of the command "scan" takes, as it is written on the command line. */
const SCAN_FLAG_VALUES: Readonly<Record<string, string>> = {
  "--tarball": "--tarball <file.tgz>",
  "--extra-rules": "--extra-rules <rules.tsv>",
}

/** The command line of redactor, read into its parts. */
export interface ParsedScanArgs {
  readonly help: boolean
  readonly version: boolean
  readonly paths: string[]
  readonly tarballs: string[]
  readonly extraRules: string[]
  readonly json: boolean
}

/** The refusal of a command line that redactor does not understand. */
class UsageError extends RefusalError {}

/**
 * Reads the command line of redactor.
 *
 * Every refusal of this function carries the verdict on its first line, the word that was given
 * where a word of the command line was expected, the nearest match, and the way out as a
 * command that works as printed.
 */
export function parseArgs(argv: readonly string[]): ParsedScanArgs {
  if (argv.length === 0) {
    throw new UsageError(
      refusalMessage({
        verdict: "REFUSED: redactor needs a command.",
        cause: "No command was given.",
        nearest: `Commands of redactor: ${COMMANDS.join(", ")}.`,
        wayOut: "Run: redactor --help",
      }),
    )
  }
  if (argv[0] === "--help" || argv[0] === "-h") {
    return { help: true, version: false, paths: [], tarballs: [], extraRules: [], json: false }
  }
  if (argv[0] === "--version" || argv[0] === "-V") {
    return { help: false, version: true, paths: [], tarballs: [], extraRules: [], json: false }
  }
  if (argv[0] !== "scan") {
    throw new UsageError(
      refusalMessage({
        verdict: "REFUSED: the command line of redactor was not understood.",
        cause: `The word "${argv[0]}" was given where a command of redactor was expected.`,
        nearest: `Commands of redactor: ${COMMANDS.join(", ")}.`,
        wayOut: "Run: redactor --help",
      }),
    )
  }

  const paths: string[] = []
  const tarballs: string[] = []
  const extraRules: string[] = []
  let json = false
  let positionalOnly = false

  for (let i = 1; i < argv.length; i += 1) {
    const arg = argv[i]
    if (positionalOnly) {
      paths.push(arg)
      continue
    }
    if (arg === "--help" || arg === "-h") {
      return { help: true, version: false, paths: [], tarballs: [], extraRules: [], json: false }
    }
    if (arg === "--") {
      positionalOnly = true
      continue
    }
    if (arg === "--json") {
      json = true
      continue
    }
    if (arg === "--tarball" || arg === "--extra-rules") {
      const value = argv[i + 1]
      if (value === undefined || value === "" || value.startsWith("-")) {
        throw new UsageError(
          refusalMessage({
            verdict: `REFUSED: the flag "${arg}" was given without the file path it takes.`,
            cause:
              value === undefined
                ? `No value was given for the flag "${arg}".`
                : `The value "${value}" was given where the file path of the flag was expected.`,
            nearest: `The flag "${arg}" takes one file path:  ${SCAN_FLAG_VALUES[arg]}`,
            wayOut: "Run: redactor --help",
          }),
        )
      }
      if (arg === "--tarball") tarballs.push(value)
      else extraRules.push(value)
      i += 1
      continue
    }
    if (arg.startsWith("-")) {
      throw new UsageError(
        refusalMessage({
          verdict: "REFUSED: the command line of redactor was not understood.",
          cause: `The flag "${arg}" was given where a flag of the command "scan" was expected.`,
          nearest: `Flags of the command "scan": ${SCAN_FLAGS.join(", ")}.`,
          wayOut: "Run: redactor --help",
        }),
      )
    }
    paths.push(arg)
  }

  if (paths.length === 0 && tarballs.length === 0) {
    throw new UsageError(
      refusalMessage({
        verdict: "REFUSED: redactor scan needs something to scan.",
        cause: "Neither a path nor a --tarball <file.tgz> was given.",
        wayOut: "Run: redactor scan <path>\nOr: redactor scan --tarball <file.tgz>",
      }),
    )
  }

  return { help: false, version: false, paths, tarballs, extraRules, json }
}
