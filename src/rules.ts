/**
 * rules.ts - the rule file of the ecosystem: how it is read, how it is validated, and the
 * refusals of a rule file that breaks.
 *
 * The rule file is one file that TypeScript, Python and bash read alike (SRQ-RDC-001), so a
 * rule file that is broken is refused everywhere the same way.
 */

import { readFileSync } from "node:fs"
import { fileURLToPath } from "node:url"
import { refusalError, regexReason, type RefusalError } from "./refusal-message.js"

/** The shared rule file read by TypeScript, Python and bash (SRQ-RDC-001). */
export const REDACT_RULES_PATH = fileURLToPath(new URL("../../redact-rules.tsv", import.meta.url))

/** One rule of the shared rule file. */
export interface RedactRule {
  readonly name: string
  readonly pattern: RegExp
  readonly afterGroup: number
}

/** Counts capturing groups in a regex pattern string. */
export function countGroups(pattern: string): number {
  let count = 0
  for (let i = 0; i < pattern.length; i += 1) {
    if (pattern[i] === "\\") i += 1
    else if (pattern[i] === "(") count += 1
  }
  return count
}

/** The columns of a rule of the shared rule file, in the order the file holds them. */
const RULE_COLUMNS = "name, flags, before, secret and after"

/** The requirement that the rule file is read fail-closed (SRQ-RDC-002). */
const RULE_FILE_REQUIREMENT = "SRQ-RDC-002 in .specify/system-requirements/redactor.md"

/** The refusal of a rule file that could not be read at all. */
function ruleFileReadRefusal(filePath: string, detail: string): RefusalError {
  return refusalError({
    verdict: "ERROR: the rule file was not read.",
    cause: `The rule file ${filePath} could not be read: ${detail}`,
    nearest: `A rule holds five tab-separated columns: ${RULE_COLUMNS}.`,
    wayOut: "Check that the file exists and that it holds one rule per line.",
    rule: RULE_FILE_REQUIREMENT,
  })
}

/** The refusal of a rule file that a rule of it breaks. */
function ruleFileRefusal(filePath: string, lineNumber: number, detail: string): RefusalError {
  return refusalError({
    verdict: "ERROR: the rule file was not loaded.",
    cause: `The rule file ${filePath} has a rule on line ${lineNumber}: ${detail}.`,
    nearest: `A rule holds five tab-separated columns: ${RULE_COLUMNS}.`,
    wayOut: `Fix line ${lineNumber} of ${filePath} and run: redactor scan <path>`,
    rule: RULE_FILE_REQUIREMENT,
  })
}

/**
 * Loads and validates a 5-column TSV rule file; throws on missing or malformed rules
 * (SRQ-RDC-002, SRQ-RDC-003).
 */
export function loadRulesFromFile(filePath: string): RedactRule[] {
  let content: string
  try {
    content = readFileSync(filePath, "utf8")
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error)
    throw ruleFileReadRefusal(filePath, detail)
  }
  const rules: RedactRule[] = []
  const lines = content.split("\n")
  for (let index = 0; index < lines.length; index += 1) {
    const lineNumber = index + 1
    const line = lines[index].replace(/\r$/, "")
    if (line.trim() === "" || line.startsWith("#")) continue
    const columns = line.split("\t")
    if (columns.length !== 5) {
      throw ruleFileRefusal(
        filePath,
        lineNumber,
        `the rule "${columns[0]}" has ${columns.length} columns instead of 5`,
      )
    }
    const [name, flags, before, valuePattern, after] = columns
    if (name.trim() === "") {
      throw ruleFileRefusal(filePath, lineNumber, "the rule has an empty name")
    }
    if (flags !== "-" && flags !== "i") {
      throw ruleFileRefusal(
        filePath,
        lineNumber,
        `the rule "${name}" has the flags "${flags}", which are neither "-" nor "i"`,
      )
    }
    if (valuePattern === "") {
      throw ruleFileRefusal(filePath, lineNumber, `the rule "${name}" has an empty secret pattern`)
    }
    let pattern: RegExp
    try {
      pattern = new RegExp(`(${before})${valuePattern}(${after})`, flags === "i" ? "gi" : "g")
    } catch (error) {
      throw ruleFileRefusal(
        filePath,
        lineNumber,
        `the rule "${name}" has a pattern that is not a valid regular expression: ${regexReason(error)}`,
      )
    }
    rules.push({
      name,
      pattern,
      afterGroup: 2 + countGroups(before) + countGroups(valuePattern),
    })
  }
  return rules
}

/** Loads and validates the shared TSV rule file; throws on missing or malformed rules (SRQ-RDC-002). */
export function loadRedactRules(path: string = REDACT_RULES_PATH): RedactRule[] {
  return loadRulesFromFile(path)
}
