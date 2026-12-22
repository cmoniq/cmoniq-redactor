/**
 * Zero-I/O built-in fallback secret scrubber used only when the shared `redact-rules.tsv`
 * itself cannot be read or parsed (SRQ-RDC-002, SRQ-RDC-003).
 *
 * Keeps structural refusal diagnostics readable without failing open on raw secrets.
 */

const REDACTED_MARKER = "[REDACTED]"

const PRIVATE_KEY_FALLBACK = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g

const FALLBACK_SCRUB_RULES: readonly { readonly pattern: RegExp; readonly replace: string }[] = [
  { pattern: PRIVATE_KEY_FALLBACK, replace: REDACTED_MARKER },
  { pattern: /\b(Bearer|Basic)[ \t]+[A-Za-z0-9._~+/=-]{8,}/gi, replace: `$1 ${REDACTED_MARKER}` },
  {
    pattern: /\b(gh[pousr]_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16})\b/g,
    replace: REDACTED_MARKER,
  },
  { pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, replace: REDACTED_MARKER },
  {
    pattern: /(\b(?:password|passwd|secret|token|api[ _-]?key)[ \t]*[=:][ \t]*['"]?)[^ \t\r\n,;'"`]+/gi,
    replace: `$1${REDACTED_MARKER}`,
  },
]

/** Scrubs common credential patterns without reading any external rule file. */
export function scrubFallbackText(text: string): string {
  let out = text
  for (const rule of FALLBACK_SCRUB_RULES) {
    out = out.replace(rule.pattern, rule.replace)
  }
  return out
}
