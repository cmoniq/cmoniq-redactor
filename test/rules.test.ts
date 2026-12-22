import assert from "node:assert/strict"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import { REDACTED, countGroups, loadRedactRules, redactText } from "../src/index.js"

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
