import assert from "node:assert/strict"
import { spawnSync } from "node:child_process"
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join, resolve } from "node:path"
import { after, test } from "node:test"
import { fileURLToPath, pathToFileURL } from "node:url"
import {
  REDACTED,
  REDACTION_FAILED,
  countGroups,
  isSensitiveKey,
  loadRedactRules,
  loadRulesFromFile,
  redactObject,
  redactText,
  redactTextSafe,
} from "../src/index.js"
import { cmonLoggingRoot, sharedExamples } from "./helpers.js"

/** The folder that holds the archive of this run: the logger of the redactor writes there. */
const archiveDir = mkdtempSync(join(tmpdir(), "redactor-archive-"))
process.env.CMON_LOG_DIR = archiveDir

after(() => {
  delete process.env.CMON_LOG_DIR
  rmSync(archiveDir, { recursive: true, force: true })
})

/** The shared example suite, read once: every language of the ecosystem runs it. */
const SHARED_EXAMPLES = sharedExamples()

test("TST-RDC-001: the redactor writes every shared example as the shared rule file says", { skip: SHARED_EXAMPLES.length === 0 ? "the shared example suite lives with the source of cmon-logging and is not part of a published install" : false }, () => {
  assert.ok(SHARED_EXAMPLES.length > 10, "the shared example suite must hold more than ten examples")
  for (const { input, expected } of SHARED_EXAMPLES) {
    assert.equal(redactText(input), expected, `input: ${input}`)
  }
})

test("TST-RDC-001: redacts secrets and personal data consistently from shared rule file", () => {
  assert.equal(redactText("Authorization: Bearer supersecrettoken123"), `Authorization: Bearer ${REDACTED}`)
  assert.equal(redactText("api key = supersecret99"), `api key = ${REDACTED}`)
  assert.equal(redactText("API Key: keyval42"), `API Key: ${REDACTED}`)
  assert.equal(redactText("contact alice.smith@example.org for details"), `contact ${REDACTED} for details`)
  assert.equal(redactText("IBAN DE89370400440532013000 transferred"), `IBAN ${REDACTED} transferred`)
  assert.equal(redactText("call +49 170 1234567 today"), `call ${REDACTED} today`)
  assert.equal(redactText("approval token: the remote server"), "approval token: the remote server")
  assert.equal(isSensitiveKey("userEmail"), true)
  assert.equal(isSensitiveKey("promptTokens"), false)

  const obj = redactObject({ email: "a@b.com", note: "key sk-123456789012345678901234", count: 3 }) as Record<string, unknown>
  assert.equal(obj.email, REDACTED)
  assert.equal(obj.note, `key ${REDACTED}`)
  assert.equal(obj.count, 3)
})

test("TST-RDC-001: redactObject preserves shared non-circular refs, marks real cycles, and redacts Map and Set", () => {
  const shared = { label: "ok", note: "password=hunter2" }
  const out = redactObject({ first: shared, second: shared }) as {
    first: { label: string; note: string }
    second: { label: string; note: string }
  }
  assert.deepEqual(out.first, { label: "ok", note: `password=${REDACTED}` })
  assert.deepEqual(out.second, { label: "ok", note: `password=${REDACTED}` })

  const cyclic: Record<string, unknown> = { label: "root" }
  cyclic.self = cyclic
  const cycOut = redactObject(cyclic) as Record<string, unknown>
  assert.equal(cycOut.label, "root")
  assert.equal(cycOut.self, "[Circular]")

  const mapInput = new Map<string, unknown>([
    ["password", "hunter2"],
    ["note", "token=abc12345"],
    ["count", 7],
  ])
  assert.deepEqual(redactObject(mapInput), {
    password: REDACTED,
    note: `token=${REDACTED}`,
    count: 7,
  })

  const setInput = new Set<unknown>(["secret=xyz999", "plain"])
  assert.deepEqual(redactObject(setInput), [`secret=${REDACTED}`, "plain"])
})

test("TST-RDC-001: a field whose key names a secret or a personal datum is hidden even when the value matches no pattern", () => {
  const obj = redactObject({
    password: "hunter2",
    email: "alice",
    homeAddress: "Elm Street 1",
    postalAddress: "Main Road 9",
    name: "redactor",
    count: 3,
  }) as Record<string, unknown>
  assert.equal(obj.password, REDACTED)
  assert.equal(obj.email, REDACTED)
  assert.equal(obj.homeAddress, REDACTED)
  assert.equal(obj.postalAddress, REDACTED)
  assert.equal(obj.name, "redactor", "generic name keys stay readable")
  assert.equal(obj.count, 3)
})

test("TST-RDC-001: redacts single-line PEM headers via shared rules and collapses multi-line PEM blocks", () => {
  const rules = loadRedactRules()
  assert.ok(
    rules.some((rule) => rule.name === "private-key"),
    "private-key single-line header rule lives in shared redact-rules.tsv",
  )

  const header = "-----BEGIN " + "RSA PRIVATE KEY-----"
  const footer = "-----END " + "RSA PRIVATE KEY-----"
  assert.equal(redactText(`saw ${header}`), `saw ${REDACTED}`)
  assert.equal(
    redactText(`before\n${header}\nMIIEvQIBADANBgkqhkiG9w0BAQE\n${footer}\nafter`),
    `before\n${REDACTED}\nafter`,
  )
})

test("TST-RDC-001: redactObject bounds recursion at MAX_REDACT_DEPTH = 4 with [Circular]", () => {
  const nested = {
    level1: {
      level2: {
        level3: {
          noteLeaf: "password=visible-at-depth-3",
          level4: {
            deepKey: "stopped-at-depth-4",
          },
        },
      },
    },
  }
  const out = redactObject(nested) as {
    level1: {
      level2: {
        level3: {
          noteLeaf: string
          level4: unknown
        }
      }
    }
  }
  assert.equal(out.level1.level2.level3.noteLeaf, `password=${REDACTED}`)
  assert.equal(out.level1.level2.level3.level4, "[Circular]")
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

test("TST-RDC-002: broken shared redact-rules.tsv preserves RefusalError reason in archive and emits no stderr WARN", () => {
  const packageRoot = dirname(dirname(dirname(fileURLToPath(import.meta.url))))
  const loggingRoot = cmonLoggingRoot()
  const sandbox = mkdtempSync(join(tmpdir(), "redactor-broken-shared-"))
  const logs = join(sandbox, "logs")
  try {
    const redactorCopy = join(sandbox, "redactor")
    const loggingCopy = join(sandbox, "cmon-logging")
    mkdirSync(join(redactorCopy, "node_modules", "@cmoniq"), { recursive: true })
    mkdirSync(logs, { recursive: true })
    cpSync(join(packageRoot, "package.json"), join(redactorCopy, "package.json"))
    cpSync(join(packageRoot, "dist"), join(redactorCopy, "dist"), { recursive: true })
    // Corrupt the shared rule file that both redactor and sibling cmon-logging resolve in monorepo layout.
    writeFileSync(join(redactorCopy, "redact-rules.tsv"), "broken-shared-rule\tonly-two-cols\n", "utf8")

    cpSync(join(loggingRoot, "package.json"), join(loggingCopy, "package.json"))
    cpSync(join(loggingRoot, "dist"), join(loggingCopy, "dist"), { recursive: true })
    mkdirSync(join(loggingCopy, "node_modules", "@cmoniq"), { recursive: true })
    symlinkSync(
      resolve(loggingRoot, "..", "cmoniq-config"),
      join(loggingCopy, "node_modules", "@cmoniq", "cmoniq-config"),
      "dir",
    )
    symlinkSync(loggingCopy, join(redactorCopy, "node_modules", "@cmoniq", "cmoniq-logging"), "dir")

    const entryUrl = pathToFileURL(join(redactorCopy, "dist", "src", "index.js")).href
    const secret = "sk-neverleak1234567890abcdef"
    const script = [
      `import { redactTextSafe } from ${JSON.stringify(entryUrl)};`,
      `process.stdout.write(redactTextSafe(${JSON.stringify(`token=${secret}`)}));`,
    ].join("\n")
    const res = spawnSync(process.execPath, ["--input-type=module", "-e", script], {
      encoding: "utf8",
      env: { ...process.env, CMON_LOG_DIR: logs },
    })
    assert.equal(res.status, 0, res.stderr)
    assert.equal(res.stdout, REDACTION_FAILED)
    assert.equal(res.stderr, "", "redactTextSafe must not emit undocumented stderr WARN lines")

    const files = readdirSync(logs).filter((name) => /_redactor(?:_WARN)?\.log$/.test(name))
    assert.equal(files.length, 1, `expected one finalized redactor archive, found: ${readdirSync(logs).join(", ")}`)
    const archive = readFileSync(join(logs, files[0]), "utf8")
    assert.equal(archive.includes(secret), false, "unredacted text must never reach archive")
    assert.match(archive, /event=redactor\.redaction\.failed/)
    assert.match(archive, /err\.name=RefusalError/)
    assert.match(archive, /err\.message=.*redact-rules\.tsv/)
    assert.match(archive, /has 2 columns instead of 5/)
  } finally {
    rmSync(sandbox, { recursive: true, force: true })
  }
})

test("TST-RDC-002: redactTextSafe still returns [REDACTION FAILED] if refusal logging throws", () => {
  const throwingLogger = {
    warn() {
      throw new Error("simulated logger sink crash")
    },
  }
  assert.equal(
    redactTextSafe("secret=never-leak-this", "/nonexistent/redact-rules.tsv", throwingLogger),
    REDACTION_FAILED,
  )
})

test("TST-RDC-001: loadRulesFromFile isolates valuePattern alternation and countGroups ignores char-class and non-capturing groups", () => {
  assert.equal(countGroups("[(]"), 0)
  assert.equal(countGroups("(?:foo|bar)"), 0)
  assert.equal(countGroups("(?<=pre)(cap)"), 1)
  assert.equal(countGroups("(?<tok>cap)"), 1)

  const dir = mkdtempSync(join(tmpdir(), "redactor-rule-groups-"))
  try {
    const altFile = join(dir, "alt.tsv")
    writeFileSync(altFile, "alt-secret\t-\tpre=\talpha_secret|beta_secret\t;end\n", "utf8")
    const altRules = loadRulesFromFile(altFile)
    assert.equal(redactText("pre=alpha_secret;end", altRules), `pre=${REDACTED};end`)
    assert.equal(redactText("pre=beta_secret;end", altRules), `pre=${REDACTED};end`)

    const clsFile = join(dir, "cls.tsv")
    writeFileSync(clsFile, "cls-secret\t-\t[(]\tSECRET_TOKEN\t;tail\n", "utf8")
    assert.equal(redactText("x(SECRET_TOKEN;tail", loadRulesFromFile(clsFile)), `x(${REDACTED};tail`)

    const nonCapFile = join(dir, "noncap.tsv")
    writeFileSync(nonCapFile, "noncap-secret\t-\t(?:pre=)\t(?:foo_secret|bar_secret)\t;tail\n", "utf8")
    assert.equal(redactText("pre=bar_secret;tail", loadRulesFromFile(nonCapFile)), `pre=${REDACTED};tail`)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
