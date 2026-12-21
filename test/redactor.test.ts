import assert from "node:assert/strict"
import { writeFileSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { after, test } from "node:test"
import {
  REDACTED,
  REDACTION_FAILED,
  isSensitiveKey,
  loadRedactRules,
  redactObject,
  redactText,
  redactTextSafe,
} from "../src/index.js"

/** The folder that holds the archive of this run: the logger of the redactor writes there. */
const archiveDir = mkdtempSync(join(tmpdir(), "redactor-archive-"))
process.env.CMON_LOG_DIR = archiveDir

after(() => {
  delete process.env.CMON_LOG_DIR
  rmSync(archiveDir, { recursive: true, force: true })
})

test("TST-RDC-001: redacts secrets and personal data consistently from shared rule file", () => {
  assert.equal(redactText("Authorization: Bearer supersecrettoken123"), `Authorization: Bearer ${REDACTED}`)
  assert.equal(redactText("contact alice.smith@example.org for details"), `contact ${REDACTED} for details`)
  assert.equal(redactText("IBAN DE89370400440532013000 transferred"), `IBAN ${REDACTED} transferred`)
  assert.equal(redactText("call +49 170 1234567 today"), `call ${REDACTED} today`)
  assert.equal(redactText("approval token: the board"), "approval token: the board")
  assert.equal(isSensitiveKey("userEmail"), true)
  assert.equal(isSensitiveKey("promptTokens"), false)

  const obj = redactObject({ email: "a@b.com", note: "key sk-123456789012345678901234", count: 3 }) as Record<string, unknown>
  assert.equal(obj.email, REDACTED)
  assert.equal(obj.note, `key ${REDACTED}`)
  assert.equal(obj.count, 3)
})

test("TST-RDC-001: a field whose key names a secret or a personal datum is hidden even when the value matches no pattern", () => {
  const obj = redactObject({
    password: "hunter2",
    email: "alice",
    homeAddress: "Elm Street 1",
    count: 3,
  }) as Record<string, unknown>
  assert.equal(obj.password, REDACTED)
  assert.equal(obj.email, REDACTED)
  assert.equal(obj.homeAddress, REDACTED)
  assert.equal(obj.count, 3)
})

test("TST-RDC-002: fails closed when rule file is missing or malformed", () => {
  assert.throws(() => loadRedactRules("/nonexistent/redact-rules.tsv"))
  assert.equal(redactTextSafe("secret=abc12345", "/nonexistent/redact-rules.tsv"), REDACTION_FAILED)

  const dir = mkdtempSync(join(tmpdir(), "redactor-bad-"))
  try {
    const bad = join(dir, "bad.tsv")
    writeFileSync(bad, "broken-rule\tonly-two-cols\n", "utf8")
    assert.throws(() => loadRedactRules(bad))
    assert.equal(redactTextSafe("secret=abc12345", bad), REDACTION_FAILED)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test("TST-RDC-002: a broken rule file writes [REDACTION FAILED] in place of the whole text and writes no unredacted text", () => {
  const dir = mkdtempSync(join(tmpdir(), "redactor-failed-"))
  try {
    const bad = join(dir, "bad.tsv")
    writeFileSync(bad, "broken-rule\tonly-two-cols\n", "utf8")
    const text = "the value that must not reach the archive"
    assert.equal(redactTextSafe(text, bad), REDACTION_FAILED)
    for (const name of readdirSync(archiveDir)) {
      const archive = readFileSync(join(archiveDir, name), "utf8")
      assert.equal(archive.includes(text), false, name)
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test("TST-RDC-002: the fail-closed path writes the reason of its refusal to the archive", () => {
  assert.equal(redactTextSafe("secret=abc12345", "/nonexistent/redact-rules.tsv"), REDACTION_FAILED)

  const archives = readdirSync(archiveDir).filter((name) => name.endsWith("_redactor.log"))
  assert.equal(archives.length, 1)
  const archive = readFileSync(join(archiveDir, archives[0]), "utf8")
  assert.match(archive, /event=redactor\.redaction\.failed/)
  assert.match(archive, /err\.name=RefusalError/)
  assert.match(archive, /err\.message=.*redact-rules\.tsv/)
})
