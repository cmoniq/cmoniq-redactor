/**
 * refusal-message.ts - the messages that stop something, in the shape of write-good-error-messages.
 *
 * Every message carries the verdict on its first line, the cause with the values that were
 * given, the nearest match when the program can compute one, and the way out as a command
 * that works as printed.
 *
 * A message of the redactor quotes the structure of a file - the path, the line, the name of a
 * rule - and never the text that was matched: the text that was matched is the secret the
 * redactor exists to hide.
 */

/** The parts of a message that stops something. */
export interface RefusalMessage {
  /** What did not happen, with its verdict. */
  readonly verdict: string
  /** The values that were given and the place that was looked up. */
  readonly cause: string
  /** The value that was probably meant, when the program can compute one. */
  readonly nearest?: string
  /** The command that gets back onto the normal path. */
  readonly wayOut?: string
  /** The rule the refusal enforces. */
  readonly rule?: string
}

/** Builds the message from its parts, one part per line. */
export function refusalMessage(message: RefusalMessage): string {
  const parts = [message.verdict, message.cause, message.nearest, message.wayOut, message.rule]
  return parts.filter((part): part is string => typeof part === "string" && part.length > 0).join("\n")
}

/**
 * The error of a refusal: the message of it is the refusal, ready to be written.
 *
 * A caller that catches the error writes the message as it is - the verdict is already the
 * first line of it.
 */
export class RefusalError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "RefusalError"
  }
}

/** The error of a refusal that is built from its parts. */
export function refusalError(message: RefusalMessage): RefusalError {
  return new RefusalError(refusalMessage(message))
}

/**
 * The reason why JavaScript does not read a pattern, without the pattern itself.
 *
 * The engine writes the pattern between slashes into its message. The pattern is the text of
 * the rule file, so the reason is taken from behind it and the pattern is not quoted again.
 */
export function regexReason(error: unknown): string {
  const detail = error instanceof Error ? error.message : String(error)
  const marker = "Invalid regular expression: "
  if (!detail.startsWith(marker)) return detail
  const behind = detail.slice(marker.length)
  const separator = behind.lastIndexOf(": ")
  return separator >= 0 ? behind.slice(separator + 2) : "the pattern is not a valid regular expression"
}

/**
 * The reason of a file system error, without the path that was read.
 *
 * The message of the file system ends with the path that was read and the call that read it;
 * the refusal names the path on its own, so the reason is all that is left of it.
 */
export function fsReason(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error)
  return message.replace(/^[A-Z]+: /, "").replace(/, [a-z]+ '[^']*'$/, "")
}

/** The path that a file system error names, falling back to the requested path. */
export function fsPath(error: unknown, fallback: string): string {
  const path = error instanceof Error ? (error as NodeJS.ErrnoException).path : undefined
  return typeof path === "string" && path.length > 0 ? path : fallback
}
