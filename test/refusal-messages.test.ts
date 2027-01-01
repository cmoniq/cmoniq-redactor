import assert from "node:assert/strict"
import { spawnSync } from "node:child_process"
import { cpSync, mkdirSync, symlinkSync, writeFileSync } from "node:fs"
import { dirname, join, resolve } from "node:path"
import { test } from "node:test"
import { fileURLToPath } from "node:url"
import { loadRulesFromFile } from "../src/index.js"
import { cmonLoggingRoot, errorMessageOf, runRedactorCli, withTempDir } from "./helpers.js"

test("TST-RDC-003, WF-RDC-01: the refusal of a command line names the word that was given and the way out", () => {
  const noCommand = runRedactorCli([])
  assert.equal(noCommand.status, 2)
  assert.match(noCommand.stderr, /^REFUSED: redactor needs a command\./)
  assert.match(noCommand.stderr, /^No command was given\./m)
  assert.match(noCommand.stderr, /^Commands of redactor: scan\./m)
  assert.match(noCommand.stderr, /^Run: redactor --help$/m)

  const unknownCommand = runRedactorCli(["frobnicate"])
  assert.equal(unknownCommand.status, 2)
  assert.match(unknownCommand.stderr, /^REFUSED: the command line of redactor was not understood\./)
  assert.match(
    unknownCommand.stderr,
    /^The word "frobnicate" was given where a command of redactor was expected\./m,
  )

  const unknownFlag = runRedactorCli(["scan", "--bogus-flag"])
  assert.equal(unknownFlag.status, 2)
  assert.match(
    unknownFlag.stderr,
    /^The flag "--bogus-flag" was given where a flag of the command "scan" was expected\./m,
  )
  assert.match(unknownFlag.stderr, /^Flags of the command "scan": --tarball, --extra-rules, --json\./m)

  const missingValue = runRedactorCli(["scan", "--tarball"])
  assert.equal(missingValue.status, 2)
  assert.match(missingValue.stderr, /^REFUSED: the flag "--tarball" was given without the file path it takes\./)
  assert.match(missingValue.stderr, /^No value was given for the flag "--tarball"\./m)
  assert.match(missingValue.stderr, /^The flag "--tarball" takes one file path: {2}--tarball <file\.tgz>$/m)

  const flagWithoutItsPath = runRedactorCli(["scan", "--extra-rules", "--json"])
  assert.equal(flagWithoutItsPath.status, 2)
  assert.match(
    flagWithoutItsPath.stderr,
    /^The value "--json" was given where the file path of the flag was expected\./m,
  )

  const nothingToScan = runRedactorCli(["scan"])
  assert.equal(nothingToScan.status, 2)
  assert.match(nothingToScan.stderr, /^REFUSED: redactor scan needs something to scan\./)
  assert.match(nothingToScan.stderr, /^Run: redactor scan <path>$/m)
  assert.match(nothingToScan.stderr, /^Or: redactor scan --tarball <file\.tgz>$/m)
})

test("TST-RDC-002: the refusal of a broken rule file names the file, the line and the rule", () => {
  withTempDir("redactor-refusal-", (dir) => {
    const wrongColumns = join(dir, "wrong-columns.tsv")
    writeFileSync(wrongColumns, "# a comment\nbroken-rule\tonly-two-cols\n", "utf8")
    const columns = errorMessageOf(() => loadRulesFromFile(wrongColumns))
    assert.match(columns, /^ERROR: the rule file was not loaded\./)
    assert.match(columns, new RegExp(`The rule file ${wrongColumns} has a rule on line 2`))
    assert.match(columns, /the rule "broken-rule" has 2 columns instead of 5\./)
    assert.match(columns, new RegExp(`Fix line 2 of ${wrongColumns} and run: redactor scan <path>`))
    assert.match(columns, /^SRQ-RDC-002 in \.specify\/system-requirements\/redactor\.md$/m)

    const emptyName = join(dir, "empty-name.tsv")
    writeFileSync(emptyName, "\t-\t\tvalue\t\n", "utf8")
    assert.match(errorMessageOf(() => loadRulesFromFile(emptyName)), /the rule has an empty name\./)

    const badFlags = join(dir, "bad-flags.tsv")
    writeFileSync(badFlags, "broken-rule\tg\t\tvalue\t\n", "utf8")
    assert.match(
      errorMessageOf(() => loadRulesFromFile(badFlags)),
      /the rule "broken-rule" has the flags "g", which are neither "-" nor "i"\./,
    )

    const emptySecret = join(dir, "empty-secret.tsv")
    writeFileSync(emptySecret, "broken-rule\t-\tprefix\t\tsuffix\n", "utf8")
    assert.match(
      errorMessageOf(() => loadRulesFromFile(emptySecret)),
      /the rule "broken-rule" has an empty secret pattern\./,
    )

    const singleColumn = join(dir, "single-column.tsv")
    const leakedPattern = "([unclosed-secret-pattern"
    writeFileSync(singleColumn, `spaced-rule i ${leakedPattern} [A-Z]+\n`, "utf8")
    const singleColMsg = errorMessageOf(() => loadRulesFromFile(singleColumn))
    assert.match(singleColMsg, /^ERROR: the rule file was not loaded\./)
    assert.match(singleColMsg, new RegExp(`The rule file ${singleColumn} has a rule on line 1`))
    assert.match(singleColMsg, /has 1 column instead of 5\./)
    assert.equal(singleColMsg.includes(leakedPattern), false, "single-column broken line must not echo pattern text")
  })
})

test("TST-RDC-002: the refusal of a pattern that is not a regular expression quotes the reason and not the pattern", () => {
  withTempDir("redactor-refusal-", (dir) => {
    const badPattern = join(dir, "bad-pattern.tsv")
    writeFileSync(badPattern, "broken-rule\t-\t\t([unclosed\t\n", "utf8")
    const message = errorMessageOf(() => loadRulesFromFile(badPattern))
    assert.match(
      message,
      /the rule "broken-rule" has a pattern that is not a valid regular expression: Unterminated character class\./,
    )
    assert.equal(message.includes("([unclosed"), false)
  })
})

test("TST-RDC-002: the refusal of a rule file that cannot be read names the file and the reason", () => {
  withTempDir("redactor-refusal-", (dir) => {
    const missing = join(dir, "missing.tsv")
    const message = errorMessageOf(() => loadRulesFromFile(missing))
    assert.match(message, /^ERROR: the rule file was not read\./)
    assert.match(message, new RegExp(`The rule file ${missing} could not be read: .*(ENOENT|no such file or directory)`, "i"))
    assert.match(message, /^A rule holds five tab-separated columns: name, flags, before, secret and after\./m)
  })
})

test("TST-RDC-003: the refusal of a path that cannot be read names the path and the reason", () => {
  const res = runRedactorCli(["scan", "/nonexistent/scan-target"])
  assert.equal(res.status, 2)
  assert.match(res.stderr, /^ERROR: the path was not scanned\./)
  assert.match(res.stderr, /^The path \/nonexistent\/scan-target could not be read: no such file or directory$/m)
  assert.match(res.stderr, /^Run: redactor scan <path>$/m)
})

test("TST-RDC-003: the refusal of a tarball that cannot be read names the archive and the way out", () => {
  const missing = runRedactorCli(["scan", "--tarball", "/nonexistent/archive.tgz"])
  assert.equal(missing.status, 2)
  assert.match(missing.stderr, /^ERROR: the tarball was not inspected\./)
  assert.match(missing.stderr, /^The archive \/nonexistent\/archive\.tgz could not be read: no such file or directory$/m)
  assert.match(missing.stderr, /^Run: redactor scan --tarball <file\.tgz>$/m)

  const notAnArchive = withTempDir("redactor-refusal-", (dir) => {
    const plainFile = join(dir, "plain.txt")
    writeFileSync(plainFile, "not an archive\n", "utf8")
    return runRedactorCli(["scan", "--tarball", plainFile])
  })
  assert.equal(notAnArchive.status, 2)
  assert.match(notAnArchive.stderr, /^ERROR: the tarball was not inspected\./)
  assert.match(notAnArchive.stderr, /^Run: redactor scan --tarball <file\.tgz>$/m)
})

test("TST-RDC-003: the refusal of the command line does not echo a secret that was given by mistake", () => {
  const secret = "ghp_0123456789abcdef0123456789abcd"
  const res = runRedactorCli(["scan", `--${secret}`])
  assert.equal(res.status, 2)
  assert.match(res.stderr, /^REFUSED:/)
  assert.equal(res.stderr.includes(secret), false)
  assert.match(res.stderr, /\[REDACTED\]/)
})

test("TST-RDC-003: CLI refusal still scrubs a secret in an unknown flag when shared redact-rules.tsv is broken", () => {
  const packageRoot = dirname(dirname(dirname(fileURLToPath(import.meta.url))))
  const loggingRoot = cmonLoggingRoot()
  withTempDir("redactor-cli-broken-rules-", (dir) => {
    const redactorCopy = join(dir, "redactor")
    const loggingCopy = join(dir, "cmon-logging")
    mkdirSync(join(redactorCopy, "node_modules", "@cmoniq"), { recursive: true })
    cpSync(join(packageRoot, "package.json"), join(redactorCopy, "package.json"))
    cpSync(join(packageRoot, "dist"), join(redactorCopy, "dist"), { recursive: true })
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

    const secret = "ghp_0123456789abcdef0123456789abcd"
    const res = spawnSync(process.execPath, [join(redactorCopy, "dist", "src", "cli.js"), "scan", `--${secret}`], {
      encoding: "utf8",
    })
    assert.equal(res.status, 2)
    assert.match(res.stderr, /^REFUSED:/)
    assert.equal(res.stderr.includes(secret), false, "CLI refusal must not fail open and echo secret")
    assert.match(res.stderr, /\[REDACTED\]/)
  })
})

test("TST-RDC-003: the refusal of a scan that broke does not echo the text that was scanned", () => {
  withTempDir("redactor-refusal-", (dir) => {
    const secret = "sk-synthetic98765432109876543210"
    writeFileSync(join(dir, "app.ts"), `const key = "${secret}"\n`, "utf8")
    const brokenRules = join(dir, "broken.tsv")
    writeFileSync(brokenRules, "broken-rule\tonly-two-cols\n", "utf8")

    const res = runRedactorCli(["scan", dir, "--extra-rules", brokenRules])
    assert.equal(res.status, 2)
    assert.match(res.stderr, /^ERROR: the rule file was not loaded\./)
    assert.equal(res.stderr.includes(secret), false)
  })
})
