import assert from "node:assert/strict"
import { execFileSync } from "node:child_process"
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import { loadRulesFromFile, scanText } from "../src/index.js"
import { runRedactorCli, withTempDir } from "./helpers.js"

test("TST-RDC-003: --version and -V print the package version and exit 0", () => {
  for (const flag of ["--version", "-V"]) {
    const res = runRedactorCli([flag])
    assert.equal(res.status, 0, `${flag} failed: ${res.stderr}`)
    assert.match(res.stdout.trim(), /^\d+\.\d+\.\d+/)
    assert.equal(res.stderr, "")
  }
})

test("TST-RDC-003: loadRulesFromFile parses valid 5-column TSV and fails closed on invalid input", () => {
  assert.throws(() => loadRulesFromFile("/nonexistent/custom-rules.tsv"))

  withTempDir("redactor-rules-", (dir) => {
    const valid = join(dir, "valid.tsv")
    writeFileSync(valid, "# comment\n\ncustom-marker\ti\t\t\\bACME_TEST_MARKER_[0-9]+\\b\t\n", "utf8")
    const rules = loadRulesFromFile(valid)
    assert.equal(rules.length, 1)
    assert.equal(rules[0].name, "custom-marker")

    const badCols = join(dir, "bad-cols.tsv")
    writeFileSync(badCols, "broken\ti\tonly-three\n", "utf8")
    assert.throws(() => loadRulesFromFile(badCols))

    const badFlags = join(dir, "bad-flags.tsv")
    writeFileSync(badFlags, "broken\tg\t\tfoo\t\n", "utf8")
    assert.throws(() => loadRulesFromFile(badFlags))

    const emptySecret = join(dir, "empty-secret.tsv")
    writeFileSync(emptySecret, "broken\t-\tprefix\t\tsuffix\n", "utf8")
    assert.throws(() => loadRulesFromFile(emptySecret))

    const badRegex = join(dir, "bad-regex.tsv")
    writeFileSync(badRegex, "broken\t-\t\t([unclosed\t\n", "utf8")
    assert.throws(() => loadRulesFromFile(badRegex))
  })
})

test("TST-RDC-003: scanText reports rules and 1-based line numbers without matched values", () => {
  const secretToken = "ghp_0123456789abcdef0123456789abcd"
  const secretEmail = "fixture.user@example.invalid"
  const text = [
    "clean line one",
    `token value ${secretToken}`,
    "clean line three",
    `contact ${secretEmail}`,
    "-----BEGIN RSA PRIVATE KEY-----",
  ].join("\n")

  const findings = scanText(text)
  assert.deepEqual(findings, [
    { rule: "known-key", line: 2 },
    { rule: "email-address", line: 4 },
    { rule: "private-key", line: 5 },
  ])

  const serialized = JSON.stringify(findings)
  assert.equal(serialized.includes(secretToken), false)
  assert.equal(serialized.includes(secretEmail), false)

  // Repeated scanText calls must remain deterministic (no mutable regex lastIndex drift).
  assert.deepEqual(scanText(text), findings)
  assert.deepEqual(scanText("completely clean text\nsecond clean line\n"), [])
})

test("TST-RDC-003: CLI --help and -h exit 0", () => {
  for (const flag of ["--help", "-h"]) {
    const res = runRedactorCli([flag])
    assert.equal(res.status, 0)
    assert.match(res.stdout, /redactor scan/)
  }
})

test("TST-RDC-003, WF-RDC-01: CLI scans clean directory, skipping .git, node_modules, binary files, and allowed env templates", () => {
  withTempDir("redactor-clean-", (dir) => {
    writeFileSync(join(dir, "index.js"), "export const ok = true\n", "utf8")
    writeFileSync(join(dir, ".env.example"), "PORT=3000\n", "utf8")
    writeFileSync(join(dir, ".env.template"), "HOST=localhost\n", "utf8")

    // Binary file containing a NUL byte in the first 8 KiB must be skipped even if it has secret-like text.
    writeFileSync(join(dir, "blob.bin"), Buffer.from("hdr\0password=binarysecretvalue123"))

    // .git and node_modules must be skipped during directory walk.
    mkdirSync(join(dir, ".git"), { recursive: true })
    writeFileSync(join(dir, ".git", "config"), "password=ignoredgitsecret\n", "utf8")
    mkdirSync(join(dir, "node_modules", "dep"), { recursive: true })
    writeFileSync(join(dir, "node_modules", "dep", "index.js"), "password=ignoreddepsecret\n", "utf8")

    const res = runRedactorCli(["scan", dir, "--json"])
    assert.equal(res.status, 0)
    const report = JSON.parse(res.stdout) as { ok: boolean; scannedFiles: number; findings: unknown[] }
    assert.equal(report.ok, true)
    assert.equal(report.scannedFiles, 3)
    assert.deepEqual(report.findings, [])
  })
})

test("TST-RDC-003, WF-RDC-01: CLI flags dirty files and forbidden filenames without emitting secret values", () => {
  withTempDir("redactor-dirty-", (dir) => {
    const secretVal = "sk-synthetic98765432109876543210"
    writeFileSync(join(dir, "app.ts"), `const k = "${secretVal}"\n`, "utf8")
    writeFileSync(join(dir, ".env"), "DEBUG=1\n", "utf8")
    writeFileSync(join(dir, ".env.local"), "DEBUG=1\n", "utf8")
    writeFileSync(join(dir, "cert.pem"), "not-a-key-body\n", "utf8")
    writeFileSync(join(dir, "tls.key"), "not-a-key-body\n", "utf8")
    writeFileSync(join(dir, "id_rsa"), "placeholder\n", "utf8")
    writeFileSync(join(dir, "id_ed25519"), "placeholder\n", "utf8")
    writeFileSync(join(dir, ".npmrc"), "registry=https://registry.npmjs.org/\n", "utf8")

    const jsonRes = runRedactorCli(["scan", dir, "--json"])
    assert.equal(jsonRes.status, 1)
    assert.equal(jsonRes.stdout.includes(secretVal), false)
    assert.equal(jsonRes.stderr.includes(secretVal), false)

    const report = JSON.parse(jsonRes.stdout) as {
      ok: boolean
      scannedFiles: number
      findings: Array<{ rule: string; line: number; path: string }>
    }
    assert.equal(report.ok, false)
    assert.equal(report.scannedFiles, 8)

    const secretFinding = report.findings.find((f) => f.rule === "known-key")
    assert.ok(secretFinding)
    assert.equal(secretFinding.line, 1)

    const forbiddenFiles = report.findings
      .filter((f) => f.rule === "forbidden-file" && f.line === 0)
      .map((f) => f.path.split("/").pop())
      .sort()
    assert.deepEqual(forbiddenFiles, [".env", ".env.local", ".npmrc", "cert.pem", "id_ed25519", "id_rsa", "tls.key"])

    const textRes = runRedactorCli(["scan", dir])
    assert.equal(textRes.status, 1)
    assert.equal(textRes.stdout.includes(secretVal), false)
    assert.equal(textRes.stderr.includes(secretVal), false)
    assert.match(textRes.stdout, /known-key/)
    assert.match(textRes.stdout, /forbidden-file/)
  })
})

test("TST-RDC-003, WF-RDC-01: CLI supports --extra-rules and --tarball cleanly", () => {
  withTempDir("redactor-tar-test-", (dir) => {
    const extraRules = join(dir, "extra.tsv")
    writeFileSync(extraRules, "internal-tag\t-\t\t\\bSYNTHETIC_INTERNAL_4242\\b\t\n", "utf8")

    const cleanPkgDir = join(dir, "clean-pkg")
    mkdirSync(join(cleanPkgDir, "package"), { recursive: true })
    writeFileSync(join(cleanPkgDir, "package", "index.js"), "export const v = 1\n", "utf8")
    const cleanTgz = join(dir, "clean.tgz")
    execFileSync("tar", ["-czf", cleanTgz, "-C", cleanPkgDir, "package"])

    const cleanRes = runRedactorCli(["scan", "--tarball", cleanTgz, "--extra-rules", extraRules, "--json"])
    assert.equal(cleanRes.status, 0)
    const cleanReport = JSON.parse(cleanRes.stdout) as { ok: boolean; scannedFiles: number; findings: unknown[] }
    assert.equal(cleanReport.ok, true)
    assert.equal(cleanReport.scannedFiles, 1)
    assert.deepEqual(cleanReport.findings, [])

    const dirtyPkgDir = join(dir, "dirty-pkg")
    mkdirSync(join(dirtyPkgDir, "package"), { recursive: true })
    const customSecret = "SYNTHETIC_INTERNAL_4242"
    writeFileSync(join(dirtyPkgDir, "package", "leak.js"), `// ${customSecret}\n`, "utf8")
    writeFileSync(join(dirtyPkgDir, "package", ".env"), "FOO=bar\n", "utf8")
    const dirtyTgz = join(dir, "dirty.tgz")
    execFileSync("tar", ["-czf", dirtyTgz, "-C", dirtyPkgDir, "package"])

    const dirtyRes = runRedactorCli(["scan", "--tarball", dirtyTgz, "--extra-rules", extraRules, "--json"])
    assert.equal(dirtyRes.status, 1)
    assert.equal(dirtyRes.stdout.includes(customSecret), false)
    assert.equal(dirtyRes.stderr.includes(customSecret), false)

    const dirtyReport = JSON.parse(dirtyRes.stdout) as {
      ok: boolean
      scannedFiles: number
      findings: Array<{ rule: string; line: number; path: string }>
    }
    assert.equal(dirtyReport.ok, false)
    assert.deepEqual(dirtyReport.findings, [
      { rule: "forbidden-file", line: 0, path: "package/.env" },
      { rule: "internal-tag", line: 1, path: "package/leak.js" },
    ])
  })
})

test("TST-RDC-003: the report of a scan holds no matched personal datum and no raw line", () => {
  withTempDir("redactor-personal-", (dir) => {
    const email = "fixture.user@example.invalid"
    const phone = "+41123456789"
    writeFileSync(join(dir, "contact.txt"), `mail ${email}\ncall ${phone}\n`, "utf8")

    const res = runRedactorCli(["scan", dir, "--json"])
    assert.equal(res.status, 1)
    for (const output of [res.stdout, res.stderr]) {
      assert.equal(output.includes(email), false)
      assert.equal(output.includes(phone), false)
    }
    // The report names the rules that matched, never the line that held them.
    assert.match(res.stdout, /email-address/)
    assert.match(res.stdout, /phone-international/)
  })
})

test("TST-RDC-003: the JSON report holds one finding per match with the fields rule, path and line", () => {
  withTempDir("redactor-json-", (dir) => {
    writeFileSync(join(dir, "app.ts"), 'const k = "sk-synthetic98765432109876543210"\n', "utf8")
    writeFileSync(join(dir, ".env"), "DEBUG=1\n", "utf8")

    const res = runRedactorCli(["scan", dir, "--json"])
    assert.equal(res.status, 1)
    const report = JSON.parse(res.stdout) as { findings: Array<Record<string, unknown>> }
    assert.equal(report.findings.length, 2)
    for (const finding of report.findings) {
      assert.deepEqual(Object.keys(finding).sort(), ["line", "path", "rule"])
    }
    assert.deepEqual(
      report.findings.map((f) => f.rule).sort(),
      ["forbidden-file", "known-key"],
    )
    assert.equal(
      report.findings.every((f) => typeof f.path === "string" && typeof f.line === "number"),
      true,
    )
  })
})

test("TST-RDC-003: the text report names the path, the line and the rule of every finding", () => {
  withTempDir("redactor-text-report-", (dir) => {
    writeFileSync(join(dir, "app.ts"), "clean\nconst k = 1\n", "utf8")

    const res = runRedactorCli(["scan", join(dir, "app.ts")])
    assert.equal(res.status, 0)
    assert.match(res.stdout, /clean: scanned 1 file\(s\), 0 findings\n$/)

    writeFileSync(join(dir, "app.ts"), 'const k = "sk-synthetic98765432109876543210"\n', "utf8")
    const dirty = runRedactorCli(["scan", join(dir, "app.ts")])
    assert.equal(dirty.status, 1)
    assert.match(dirty.stdout, /app\.ts:1: known-key\n/)
    assert.match(dirty.stdout, /found 1 finding\(s\) in 1 scanned file\(s\)\n$/)
  })
})

test("TST-RDC-003, WF-RDC-01: CLI fails closed with exit 2 on usage, missing inputs, or malformed extra rules", () => {
  assert.equal(runRedactorCli([]).status, 2)
  assert.equal(runRedactorCli(["unknown"]).status, 2)
  assert.equal(runRedactorCli(["scan"]).status, 2)
  assert.equal(runRedactorCli(["scan", "--bogus-flag"]).status, 2)
  assert.equal(runRedactorCli(["scan", "--tarball"]).status, 2)
  assert.equal(runRedactorCli(["scan", "--extra-rules"]).status, 2)
  assert.equal(runRedactorCli(["scan", "/nonexistent/scan-target"]).status, 2)
  assert.equal(runRedactorCli(["scan", "--tarball", "/nonexistent/archive.tgz"]).status, 2)

  withTempDir("redactor-fail-closed-", (dir) => {
    const cleanFile = join(dir, "ok.txt")
    writeFileSync(cleanFile, "hello\n", "utf8")

    const badTgz = join(dir, "not-a-tarball.tgz")
    writeFileSync(badTgz, "plain text not gzip", "utf8")
    assert.equal(runRedactorCli(["scan", "--tarball", badTgz]).status, 2)

    assert.equal(runRedactorCli(["scan", cleanFile, "--extra-rules", join(dir, "missing.tsv")]).status, 2)

    const malformedRules = join(dir, "malformed.tsv")
    writeFileSync(malformedRules, "bad-rule\tonly-two\n", "utf8")
    assert.equal(runRedactorCli(["scan", cleanFile, "--extra-rules", malformedRules]).status, 2)
  })
})

test("TST-RDC-003: CLI scan report scrubs matched secrets inside finding.path in text, --json, and --tarball output", () => {
  withTempDir("redactor-secret-path-", (dir) => {
    const secretVal = "sk-synthetic98765432109876543210"
    const customSecret = "SYNTHETIC_PATH_TOKEN_7788"
    const extraRules = join(dir, "extra.tsv")
    writeFileSync(extraRules, "custom-path-tag\t-\t\t\\bSYNTHETIC_PATH_TOKEN_[0-9]+\\b\t\n", "utf8")

    const scanDir = join(dir, "target")
    mkdirSync(scanDir, { recursive: true })
    writeFileSync(join(scanDir, `${secretVal}.ts`), `const k = "${secretVal}"\n`, "utf8")
    writeFileSync(join(scanDir, `${customSecret}.js`), `// ${customSecret}\n`, "utf8")

    for (const args of [
      ["scan", scanDir, "--extra-rules", extraRules, "--json"],
      ["scan", scanDir, "--extra-rules", extraRules],
    ]) {
      const res = runRedactorCli(args)
      assert.equal(res.status, 1)
      assert.equal(res.stdout.includes(secretVal), false, `secret leaked in stdout for ${args.join(" ")}`)
      assert.equal(res.stdout.includes(customSecret), false, `extra-rule secret leaked in stdout for ${args.join(" ")}`)
      assert.equal(res.stderr.includes(secretVal), false)
      assert.match(res.stdout, /\[REDACTED\]/)
    }

    const pkgDir = join(dir, "pkg-root")
    mkdirSync(join(pkgDir, "package"), { recursive: true })
    writeFileSync(join(pkgDir, "package", `${secretVal}.ts`), `const k = "${secretVal}"\n`, "utf8")
    const tgz = join(dir, "secret-path.tgz")
    execFileSync("tar", ["-czf", tgz, "-C", pkgDir, "package"])

    const tarRes = runRedactorCli(["scan", "--tarball", tgz, "--json"])
    assert.equal(tarRes.status, 1)
    assert.equal(tarRes.stdout.includes(secretVal), false, "secret in tarball member path leaked in stdout")
    const tarReport = JSON.parse(tarRes.stdout) as { findings: Array<{ path: string; rule: string; line: number }> }
    assert.deepEqual(tarReport.findings, [{ rule: "known-key", line: 1, path: "package/[REDACTED].ts" }])
  })
})
