// Best-effort credential reduction for review/display copies, never execution.
// This recognizes common formats; it is not a detector for all private data.
export const REDACTED = "[REDACTED]";

const CREDENTIAL_NAME_SOURCE = String.raw`(?:(?:[A-Za-z_][A-Za-z0-9_-]*[_-])?(?:token|secret|password|passwd|pwd|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|authorization)(?:[_-][A-Za-z0-9_-]+)?|apikey|accesskey|privatekey|clientsecret|apitoken|accesstoken|authtoken|refreshtoken)`;
const CREDENTIAL_NAME = new RegExp(`^${CREDENTIAL_NAME_SOURCE}$`, "i");
// Match credential names directly: a generic `reason: TOKEN=value` match
// would consume the inner credential before the matcher could see it.
const ASSIGNMENT = new RegExp(String.raw`(?<![A-Za-z0-9_])((?:["']?)(${CREDENTIAL_NAME_SOURCE})(?:["']?)\s*[:=]\s*)(\\"[^\r\n]*?\\"|\\'[^\r\n]*?\\'|"(?:\\[\s\S]|[^"\\])*"|'[^']*'|\x60[^\x60]*(?:\x60|$)|\$\([^\r\n]*|[^\s,;|&<>"'\x60]+|"[^"\n]*$|'[^'\n]*$)`, "gim");
const CREDENTIAL_OPTION = new RegExp(String.raw`(--(${CREDENTIAL_NAME_SOURCE})[ \t]+)("(?:\\[\s\S]|[^"\\])*"|'[^']*'|[^\s,;|&<>"'\x60]+)`, "gi");

export interface CredentialReduction {
  text: string;
  redacted: boolean;
  /** Masking swallowed more than a static credential literal. */
  material: boolean;
}

/**
 * Authorization-style credentials: the whole header value is one credential
 * unit, whatever scheme word precedes it. The value runs to the closing quote
 * or the next shell separator (`;`, `|`, `&`, `<`, `>`, backtick, a quote, a
 * new line). Bearer/Basic tokens were already masked above and keep their
 * scheme word visible, as before. Static header values mask without material
 * loss; interpolation inside the value flags it.
 */
const AUTHORIZATION_VALUE =
  /\b((?:proxy-)?authorization\s*[:=]\s*)(?:"((?:\\[\s\S]|[^"\\\r\n])*)"|'([^'\r\n]*)'|([^\r\n;|&<>"'`\\]+))([.!?]*)/gi;

/** Redact the complete input BEFORE any caller clips it. No input is mutated. */
export function reduceCredentials(input: string): CredentialReduction {
  let material = false;
  const maskAuthorizationValue = (
    whole: string,
    prefix: string,
    doubleQuoted: string | undefined,
    singleQuoted: string | undefined,
    unquoted: string | undefined,
    punctuation: string,
  ): string => {
    const quoted = doubleQuoted !== undefined || singleQuoted !== undefined;
    const quote = doubleQuoted !== undefined ? '"' : "'";
    const raw = quoted ? (doubleQuoted ?? singleQuoted ?? "") : unquoted ?? "";
    // Keep sentence punctuation outside an unquoted header mask so excerpt
    // selection cannot merge the following sentence into it.
    const punct = quoted ? punctuation : /[.!?]+$/.exec(raw)?.[0] ?? punctuation;
    const literal = quoted ? raw : raw.slice(0, raw.length - punct.length) || raw;
    if (literal === REDACTED) return whole;
    if (/[$`]/.test(literal)) material = true;
    return quoted ? `${prefix}${quote}${REDACTED}${quote}${punct}` : `${prefix}${REDACTED}${punct}`;
  };
  let text = input.replace(/-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]*?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----|$)/g, () => {
    material = true;
    return REDACTED;
  });
  // Preserve sentence punctuation after an unquoted Bearer/Basic token so
  // masking cannot merge the following unrelated sentence into the excerpt.
  text = text.replace(/\b(Bearer|Basic)\s+([A-Za-z0-9._~+\/-]+=*)/gi, (_whole, scheme: string, value: string) => {
    const punctuation = /[.!?]+$/.exec(value)?.[0] ?? "";
    return `${scheme} ${REDACTED}${punctuation}`;
  });
  text = text.replace(/\b([a-z][a-z0-9+.-]*:\/\/)([^\s/@]+@)/gi, (_whole, scheme: string, userinfo: string) => {
    if (/[$`\\]/.test(userinfo)) material = true;
    return `${scheme}${REDACTED}@`;
  });
  text = text.replace(AUTHORIZATION_VALUE, maskAuthorizationValue);
  const maskAssignment = (whole: string, prefix: string, _name: string, value: string) => {
    if (value.startsWith(REDACTED) || value === `"${REDACTED}"` || value === `'${REDACTED}'`) return whole;
    const quote = value.startsWith('\\"') || value.startsWith("\\'") ? value.slice(0, 2)
      : value[0] === '"' || value[0] === "'" ? value[0] : "";
    // Keep prose boundaries outside an unquoted credential mask so sentence
    // selection cannot pull the following unrelated sentence into the excerpt.
    // Quoted/multiline values remain masked as a whole, including punctuation.
    const punctuation = quote ? "" : /[.!?]+$/.exec(value)?.[0] ?? "";
    const literal = quote ? value.slice(quote.length, value.endsWith(quote) ? -quote.length : undefined)
      : value.slice(0, value.length - punctuation.length);
    if (literal === REDACTED) return whole;
    // Interpolation, whitespace or code inside a credential assignment can hide
    // behavior. Static tokens leave the command/recipe itself assessable.
    if (!/^[A-Za-z0-9_./+~:@%=-]*$/.test(literal + punctuation)) material = true;
    return `${prefix}${quote}${REDACTED}${quote}${punctuation}`;
  };
  text = text.replace(ASSIGNMENT, maskAssignment).replace(CREDENTIAL_OPTION, maskAssignment);
  text = text.replace(/\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|(?:gh[pousr]_|github_pat_|npm_|hf_)[A-Za-z0-9_]{16,}|glpat-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|(?:AKIA|ASIA)[A-Z0-9]{16}|AIza[A-Za-z0-9_-]{30,}|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)(?![A-Za-z0-9_-])/g, REDACTED);
  return { text, redacted: text !== input, material };
}

export function redactText(input: string): string {
  return reduceCredentials(input).text;
}

/** Copy JSON-shaped review/trace/display data, sanitizing strings and secret fields. */
export function sanitizeReviewValue<T>(value: T): T {
  if (typeof value === "string") return redactText(value) as T;
  if (Array.isArray(value)) return value.map((item) => sanitizeReviewValue(item)) as T;
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [
      redactText(key),
      CREDENTIAL_NAME.test(key) && typeof item === "string" ? REDACTED : sanitizeReviewValue(item),
    ])) as T;
  }
  return value;
}
