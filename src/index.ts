import { createLogger, defaultRedact, type LogEvent, type LogFields, type Logger } from "@cmoniq/cmoniq-logging"
import { RefusalError } from "./refusal-message.js"
import { REDACT_RULES_PATH, loadRedactRules, type RedactRule } from "./rules.js"

export {
  REDACT_RULES_PATH,
  countGroups,
  loadRedactRules,
  loadRulesFromFile,
  type RedactRule,
} from "./rules.js"

export const REDACTED = "[REDACTED]"
export const REDACTION_FAILED = "[REDACTION FAILED]"

/** Field key words that always trigger redaction (secrets + personal data). */
const SENSITIVE_KEY_WORDS: ReadonlySet<string> = new Set([
  "pass",
  "password",
  "passwd",
  "passphrase",
  "secret",
  "secrets",
  "token",
  "apikey",
  "auth",
  "authorization",
  "cookie",
  "cookies",
  "credential",
  "credentials",
  "email",
  "phone",
  "iban",
])

/** Neighbouring field key words that trigger redaction together. */
const SENSITIVE_KEY_PAIRS: readonly (readonly [string, string])[] = [
  ["api", "key"],
  ["private", "key"],
  ["access", "key"],
  ["postal", "address"],
  ["home", "address"],
]

export interface ScanFinding {
  readonly rule: string
  readonly line: number
  /** The path of the scanned item; a text scan has none. */
  readonly path?: string
}

/**
 * The type of a PEM private key - RSA, EC, OPENSSH - between the marker and the key word.
 *
 * A private key spans several lines, which the shared rule file cannot express, so the syntax
 * of the key lives here.
 */
const PRIVATE_KEY_TYPE = "[A-Z0-9 ]*"

/** The header line that opens a PEM private key block. */
const PRIVATE_KEY_HEADER = `-----BEGIN ${PRIVATE_KEY_TYPE}PRIVATE KEY-----`

/** The footer line that ends a PEM private key block. */
const PRIVATE_KEY_FOOTER = `-----END ${PRIVATE_KEY_TYPE}PRIVATE KEY-----`

/** The header of a PEM private key, matched inside a single line. */
const PRIVATE_KEY_HEADER_PATTERN = new RegExp(PRIVATE_KEY_HEADER)

/** The whole block of a PEM private key: the header, the base64 body and the footer. */
const PRIVATE_KEY_BLOCK_PATTERN = new RegExp(
  `${PRIVATE_KEY_HEADER}[\\s\\S]*?(?:${PRIVATE_KEY_FOOTER}|$)`,
  "g",
)

/** The depth at which the walk of a structured value stops and writes `[Circular]`. */
const MAX_REDACT_DEPTH = 4

/** Splits a field key into lowercase words (`XApiKey` and `x-api-key` -> `["x", "api", "key"]`). */
export function splitKeyWords(key: string): string[] {
  return key
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((word) => word.length > 0)
}

/** Returns true when a structured field key names a secret or personal-data field. */
export function isSensitiveKey(key: string): boolean {
  const words = splitKeyWords(key)
  if (words.some((word) => SENSITIVE_KEY_WORDS.has(word))) return true
  return words.some((word, i) =>
    SENSITIVE_KEY_PAIRS.some(([first, second]) => word === first && words[i + 1] === second),
  )
}

let cachedRules: RedactRule[] | undefined

/** Scans text for sensitive data, returning rule names and 1-based line numbers without matched values (SRQ-RDC-003). */
export function scanText(text: string, rules?: readonly RedactRule[]): ScanFinding[] {
  if (text === "") return []
  const active = rules ?? (cachedRules ??= loadRedactRules())
  // Strip global flag so per-line tests never depend on or mutate caller lastIndex state.
  const matchers = active.map((rule) => ({
    name: rule.name,
    regex: new RegExp(rule.pattern.source, rule.pattern.flags.replace("g", "")),
  }))
  const findings: ScanFinding[] = []
  const lines = text.split(/\r?\n/)
  for (let i = 0; i < lines.length; i += 1) {
    const lineText = lines[i]
    const lineNumber = i + 1
    if (PRIVATE_KEY_HEADER_PATTERN.test(lineText)) {
      findings.push({ rule: "private-key", line: lineNumber })
    }
    for (const matcher of matchers) {
      if (matcher.regex.test(lineText)) {
        findings.push({ rule: matcher.name, line: lineNumber })
      }
    }
  }
  return findings
}

/** Redacts private keys and every sensitive pattern defined in the shared rule file. */
export function redactText(text: string, rules?: readonly RedactRule[]): string {
  const active = rules ?? (cachedRules ??= loadRedactRules())
  let out = text.replace(PRIVATE_KEY_BLOCK_PATTERN, REDACTED)
  for (const rule of active) {
    out = out.replace(rule.pattern, (...match: string[]) => `${match[1]}${REDACTED}${match[rule.afterGroup] ?? ""}`)
  }
  return out
}

/**
 * The logger of the redactor, created when the first refusal needs it.
 *
 * A program that imports the redactor and never fails a redaction gets no logger and no
 * archive: the log folder of the machine stays as it was.
 */
let logger: Logger | undefined

/**
 * Built-in, zero-I/O fallback scrubber used only when logging a redactor refusal while the
 * shared `redact-rules.tsv` itself is broken or unreadable (SRQ-RDC-002, SRQ-CLG-020).
 * Keeps the structural refusal reason readable in the archive without ever disabling redaction.
 */
const FALLBACK_SCRUB_RULES: readonly { readonly pattern: RegExp; readonly replace: string }[] = [
  { pattern: PRIVATE_KEY_BLOCK_PATTERN, replace: REDACTED },
  { pattern: /\b(Bearer|Basic)[ \t]+[A-Za-z0-9._~+/=-]{8,}/gi, replace: `$1 ${REDACTED}` },
  {
    pattern: /\b(gh[pousr]_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16})\b/g,
    replace: REDACTED,
  },
  { pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, replace: REDACTED },
  {
    pattern: /(\b(?:password|passwd|secret|token|api[_-]?key)[ \t]*[=:][ \t]*['"]?)[^ \t\r\n,;'"`]+/gi,
    replace: `$1${REDACTED}`,
  },
]

function scrubFallbackText(text: string): string {
  let out = text
  for (const rule of FALLBACK_SCRUB_RULES) {
    out = out.replace(rule.pattern, rule.replace)
  }
  return out
}

function scrubFallbackFields(fields: LogFields): LogFields {
  const copy: Record<string, unknown> = {}
  for (const [key, value] of Object.entries(fields)) {
    copy[key] = isSensitiveKey(key) ? REDACTED : typeof value === "string" ? scrubFallbackText(value) : value
  }
  return copy
}

function redactRefusalEvent(event: LogEvent): LogEvent {
  try {
    return defaultRedact(event)
  } catch {
    // Shared rule file itself broke; scrub with built-in patterns so RefusalError diagnostics survive.
    return {
      ...event,
      message: scrubFallbackText(event.message),
      ...(event.fields ? { fields: scrubFallbackFields(event.fields) } : {}),
      ...(event.error
        ? {
            error: {
              ...event.error,
              message: scrubFallbackText(event.error.message),
              ...(event.error.stack ? { stack: scrubFallbackText(event.error.stack) } : {}),
              ...(event.error.cause ? { cause: scrubFallbackText(event.error.cause) } : {}),
            },
          }
        : {}),
    }
  }
}

/** The logger of the redactor: writes fail-closed refusal diagnostics to the archive without stderr noise. */
function getLogger(): Logger {
  logger ??= createLogger({ name: "redactor", console: false, redact: redactRefusalEvent })
  return logger
}

/**
 * Fail-closed wrapper: returns `[REDACTION FAILED]` if loading or applying rules throws (SRQ-RDC-002).
 *
 * The reason of the refusal goes to the log of the redactor: a caller that only sees
 * `[REDACTION FAILED]` cannot tell a broken rule file from a rule that does not match.
 */
export function redactTextSafe(
  text: string,
  rulesPath: string = REDACT_RULES_PATH,
  refusalLogger?: Pick<Logger, "warn">,
): string {
  try {
    const rules = rulesPath === REDACT_RULES_PATH ? undefined : loadRedactRules(rulesPath)
    return redactText(text, rules)
  } catch (error) {
    const cause = error instanceof Error ? error : new Error(String(error))
    // Only RefusalError is guaranteed free of caller text; unexpected errors log only their name.
    const safeCause = cause instanceof RefusalError ? cause : new Error(cause.name || "Error")
    try {
      ;(refusalLogger ?? getLogger()).warn(safeCause, { event: "redactor.redaction.failed" })
    } catch {
      // Fail-closed: never throw from redactTextSafe even if refusal logging fails.
    }
    return REDACTION_FAILED
  }
}

/** Deeply redacts sensitive keys and inline values inside any structured object. */
export function redactObject(value: unknown, rules?: readonly RedactRule[]): unknown {
  return redactValue(value, rules, new WeakSet<object>(), 0)
}

/**
 * Redacts one value of a structured object and every value below it.
 *
 * The walk stops at `MAX_REDACT_DEPTH` and at a value that is already on the path, and writes
 * `[Circular]` in place of it.
 */
function redactValue(
  value: unknown,
  rules: readonly RedactRule[] | undefined,
  seen: WeakSet<object>,
  depth: number,
): unknown {
  if (typeof value === "string") return redactText(value, rules)
  if (value === null || typeof value !== "object") return value
  if (value instanceof Date) return value.toISOString()
  if (depth >= MAX_REDACT_DEPTH || seen.has(value)) return "[Circular]"
  seen.add(value)
  if (Array.isArray(value)) return value.map((item) => redactValue(item, rules, seen, depth + 1))
  const copy: Record<string, unknown> = {}
  for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
    copy[key] = isSensitiveKey(key) ? REDACTED : redactValue(entry, rules, seen, depth + 1)
  }
  return copy
}
