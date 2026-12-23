import assert from "node:assert/strict"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import {
  REDACTED,
  REDACT_RULES_PATH,
  countGroups,
  loadRedactRules,
  redactText,
} from "../src/index.js"

/** The columns of a rule of the shared rule file, in the order the file holds them. */
interface SharedRuleColumns {
  readonly name: string
  readonly lineNumber: number
  readonly before: string
  readonly secretColumn: string
  readonly after: string
}

/** Reads the shared rule file as the columns it holds, without compiling it. */
function readSharedRuleColumns(): SharedRuleColumns[] {
  const lines = readFileSync(REDACT_RULES_PATH, "utf8").split("\n")
  const columns: SharedRuleColumns[] = []
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index].replace(/\r$/, "")
    if (line.trim() === "" || line.startsWith("#")) continue
    const parts = line.split("\t")
    assert.equal(parts.length, 5, `line ${index + 1} of the shared rule file must hold five columns`)
    columns.push({
      name: parts[0],
      lineNumber: index + 1,
      before: parts[2],
      secretColumn: parts[3],
      after: parts[4],
    })
  }
  return columns
}

/** Returns true when the pattern holds an alternation outside every group and character class. */
function hasTopLevelAlternation(pattern: string): boolean {
  let depth = 0
  let inClass = false
  for (let index = 0; index < pattern.length; index += 1) {
    const ch = pattern[index]
    if (ch === "\\") {
      index += 1
    } else if (inClass) {
      if (ch === "]") inClass = false
    } else if (ch === "[") {
      inClass = true
    } else if (ch === "(") {
      depth += 1
    } else if (ch === ")") {
      depth -= 1
    } else if (ch === "|" && depth === 0) {
      return true
    }
  }
  return false
}

/** Counts every group a pattern opens, the way the bash reader of the shared rule file counts them. */
function countEveryGroup(pattern: string): number {
  let count = 0
  let inClass = false
  for (let index = 0; index < pattern.length; index += 1) {
    const ch = pattern[index]
    if (ch === "\\") {
      index += 1
    } else if (inClass) {
      if (ch === "]") inClass = false
    } else if (ch === "[") {
      inClass = true
    } else if (ch === "(") {
      count += 1
    }
  }
  return count
}

test("TST-RDC-002: countGroups ignores parentheses inside character classes", () => {
  assert.equal(countGroups(String.raw`[(a)](b)[\](c)](d)`), 2)
  assert.equal(countGroups(String.raw`[]()](x)[^]()](y)`), 2)
  assert.equal(countGroups(String.raw`[\\](z)`), 1)

  const dir = mkdtempSync(join(tmpdir(), "redactor-charclass-"))
  try {
    const file = join(dir, "rules.tsv")
    writeFileSync(file, "paren-class\t-\tkey[(]\t[A-Z0-9]+\t[)]end\n", "utf8")
    const rules = loadRedactRules(file)
    assert.equal(rules[0].afterGroup, 2)
    assert.equal(redactText("key(SECRET99)end", rules), `key(${REDACTED})end`)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test("TST-RDC-001: the shared rule file stays inside the subset that bash, python and typescript compile alike", () => {
  const columns = readSharedRuleColumns()
  const rules = loadRedactRules()
  assert.equal(rules.length, columns.length, "every rule of the shared file must be loaded")

  for (const [index, rule] of columns.entries()) {
    const where = `the rule "${rule.name}" on line ${rule.lineNumber} of the shared rule file`
    // GNU sed -E has no non-capturing group: a "(?" in a column breaks the bash reader.
    for (const [label, pattern] of [
      ["before", rule.before],
      ["secret", rule.secretColumn],
      ["after", rule.after],
    ] as const) {
      assert.equal(
        pattern.includes("(?"),
        false,
        `${where} holds a "(?" in its ${label} column, which GNU sed -E cannot compile`,
      )
    }
    // The readers compose the columns differently, so a top-level alternation in the secret
    // column would make them write a different text for the same rule.
    assert.equal(
      hasTopLevelAlternation(rule.secretColumn),
      false,
      `${where} holds a top-level alternation in its secret column, which the readers compose differently`,
    )
    // The bash reader names the group of the after column with \1 to \9, and it counts every
    // group the pattern opens; the redactor must land on the same group.
    const compiled = rules[index]
    const bashGroup = 2 + countEveryGroup(rule.before) + countEveryGroup(rule.secretColumn)
    assert.equal(compiled.afterGroup, bashGroup, `${where} names another group of the after column`)
    assert.ok(compiled.afterGroup <= 9, `${where} names group ${compiled.afterGroup}, which sed cannot name`)
  }
})
