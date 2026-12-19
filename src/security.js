import {
  PAYMOS_CHECKOUT_ORIGIN,
  PAYMOS_PROBLEM_TYPE_BASE,
  PAYMOS_SHORT_CHECKOUT_ORIGIN,
  getHttpErrorCategory,
} from './catalog.js';

export const REDACTED_PLACEHOLDER = '[REDACTED]';
export const MIN_EXPLICIT_SECRET_LENGTH = 6;
export const DEFAULT_MAX_JSON_DEPTH = 64;
export const MAX_PROBLEM_BODY_BYTES = 65_536;
export const MAX_PROBLEM_STRING_LEN = 512;
export const MAX_PROBLEM_CODE_LEN = 128;
export const MAX_PROBLEM_ERRORS = 50;

/** Canonical RFC 9457 ProblemDetails response headers. */
export const PROBLEM_JSON_HEADERS = Object.freeze({
  'Content-Type': 'application/problem+json; charset=utf-8',
  'X-Content-Type-Options': 'nosniff',
  'Cache-Control': 'no-store',
});

const REDACTED_LOWER = '[redacted]';
const MAX_URL_LENGTH = 2_048;

const FORBIDDEN_OBJECT_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const CONTROL_OR_C1_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
const CONTROL_AND_LINE_SEP_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g;
const NON_PRINTABLE_ASCII_RE = /[^\x21-\x7e]/;
const DOT_SEGMENT_RE = /(?:^|\/)\.\.?(?:\/|$)/;

const CHECKOUT_INVOICE_PATH_RE = /^\/invoice\/([A-Za-z0-9_-]{1,128})$/;
const PAY_SHORT_PATH_RE = /^\/i\/([A-Za-z0-9_-]{1,128})$/;

// Non-alphanumeric anchored secret prefix detector:
// blocks `pk_`, `rk_`, `sk_`, `rs_`, `whsec_`, `wgt_` at start or after `_`/`-` (or any non-alnum)
// while preserving legitimate IDs like `inv_orders_test_123`, `inv_users_live_789`, `inv_Park_test_42`.
export const NON_ALNUM_SECRET_PREFIX_RE =
  /(?:^|[^A-Za-z0-9])(?:(?:pk|rk|sk|rs|wgt)_(?:live|test)_|whsec_|(?:pk|rk|sk|rs|wgt)_)/i;

// Strictly lowercase canonical RFC 9457 error code format.
const SAFE_CODE_RE = /^[a-z0-9_.-]{1,64}$/;

// RFC 3986 disallowed URI characters plus non-printable ASCII & quotes/brackets.
const PROBLEM_URI_DISALLOWED_RE = /[^\x21-\x7e]|[\\<>"'`^{}|[\]]/;
const PROBLEM_URI_BAD_PERCENT_RE = /%(?![0-9A-Fa-f]{2})/;
const PROBLEM_URI_TRAVERSAL_RE = /%(?:25|2e|2f|5c|00|0a|0d)/i;
const PERCENT_HEX_RUN_RE = /(?:%[0-9A-Fa-f]{2})+/g;
const fatalUtf8Decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

// Strictly linear O(N) redaction regexes (pairwise-disjoint first chars, zero nested quantifiers):
// - Pass 2: `HMAC-SHA256 <key>:<sig>` handling interleaved `[REDACTED]` in key or sig and `\/`,
//   while preserving `"HMAC-SHA256 [REDACTED]: ok"`, prose `"HMAC-SHA256 signature"`, JSON `\"`,
//   and trailing `[.!?:]+`.
const HMAC_AUTH_REDACT_RE =
  /\b(HMAC-SHA256)([ \t]+)((?:\\\/|\[REDACTED\]|[^\s:,;"'\\}\])<>\[])+):((?:\\\/|\[REDACTED\]|[^\s,;"'\\}\])<>\[])+)/gi;

// - Pass 3a: `t=<unix>,v1=<sig>[,v1=<sig>...]` webhook signature header values (non-alnum left boundary).
const WEBHOOK_HEADER_PAIR_RE =
  /(^|[^A-Za-z0-9])(t=[0-9]{1,15})((?:[ \t]*,[ \t]*v[0-9]+[ \t]*=[ \t]*(?:\\\/|\[REDACTED\]|[^\s,;"'\\}\])<>\[])+)+)/g;
const WEBHOOK_V_SEGMENT_RE =
  /([ \t]*,[ \t]*v[0-9]+[ \t]*=[ \t]*)((?:\\\/|\[REDACTED\]|[^\s,;"'\\}\])<>\[])+)/g;

// - Pass 3b: Standalone or spaced `v1 = <hex>` including interleaved `[REDACTED]` with hex chars.
//   Strictly linear O(N): `[REDACTED]` starts with `[` while `[0-9a-fA-F]` never matches `[`.
const WEBHOOK_V1_REDACT_RE =
  /(^|[^A-Za-z0-9])(v1)[ \t]*=[ \t]*((?:\[REDACTED\]|[0-9a-fA-F])+)(?![0-9a-fA-F])/g;

// - Pass 4a: HTTP Authorization / Proxy-Authorization header values carrying Basic/Token/Bearer credentials.
//   Pairwise-disjoint separator class (`\\["']` vs `["' \t:=]`) guarantees strictly linear O(N) execution.
const AUTH_HEADER_SCHEME_REDACT_RE =
  /\b((?:Proxy-)?Authorization)((?:\\["']|["' \t:=])+)(Basic|Token|Bearer)([ \t]+)((?:\\\/|\[REDACTED\]|[^\s,;"'\\}\])<>\[])+)/gi;

// - Pass 4b: Standalone `Bearer <token>` or `Basic <token>` credentials (skipping plain English prose).
const STANDALONE_SCHEME_REDACT_RE =
  /\b(Bearer|Basic)([ \t]+)((?:\\\/|\[REDACTED\]|[^\s,;"'\\}\])<>\[])+)/gi;

const SCHEME_PROSE_STOPWORDS = new Set([
  'auth',
  'authentication',
  'authorization',
  'checkout',
  'client',
  'config',
  'configuration',
  'error',
  'flow',
  'format',
  'guide',
  'header',
  'headers',
  'info',
  'is',
  'are',
  'was',
  'mode',
  'not',
  'plan',
  'scheme',
  'schemes',
  'setup',
  'token',
  'tokens',
  'usage',
  'validation',
]);
const PLAIN_PROSE_WORD_RE = /^(?:[a-z]+|[A-Z][a-z]+)$/;

// - Pass 5: Standalone Paymos credential prefixes (`pk_`, `rk_`, `sk_`, `rs_`, `whsec_`, `wgt_`)
//   using a non-alnum left boundary `[^A-Za-z0-9]` so `inv_sk_test_leak123`, `foo_whsec_secret123`,
//   and `bar_wgt_secret123` are redacted while `orders_test_`, `users_live_`, `Park_test_`,
//   `pk_test_****.`, `pk_live_*`, bare `pk_live`/`pk_test`, JSON `\"`, and trailing `[.!?:]+` are preserved.
const CREDENTIAL_TOKEN_REDACT_RE =
  /(^|[^A-Za-z0-9])((?:pk|rk|sk|rs|whsec|wgt)_(?:\\\/|\[REDACTED\]|[^\s,;"'\\}\])<>\[])+)/gi;

const TOKEN_PREFIX_ONLY_RE =
  /^(?:(?:pk|rk|sk|rs|wgt)_(?:live|test)_|whsec_|(?:pk|rk|sk|rs|wgt)_)/i;
const BARE_SCOPE_WORD_RE = /^(?:pk|rk|sk|rs)_(?:live|test)$/i;
const TRAILING_SENTENCE_PUNCT_RE = /([.!?:]+)$/;
const HAS_ALNUM_RE = /[A-Za-z0-9]/;
const PUBLIC_KEY_MASK_PREFIXES = ['pk_live_', 'pk_test_', 'rk_live_', 'rk_test_'];

export function isWellFormedUtf8String(value) {
  if (typeof value !== 'string') return false;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        i += 1;
      } else {
        return false;
      }
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return false;
    }
  }
  return true;
}

export function toAsciiLowerCase(input) {
  let out = '';
  let last = 0;
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code >= 0x41 && code <= 0x5a) {
      if (i > last) out += input.slice(last, i);
      out += String.fromCharCode(code + 0x20);
      last = i + 1;
    }
  }
  if (last === 0) return input;
  if (last < input.length) out += input.slice(last);
  return out;
}

/**
 * Strips C0/DEL/C1 control characters and Unicode line/paragraph separators (`U+2028`, `U+2029`).
 */
export function scrubControlChars(input) {
  if (typeof input !== 'string' || input.length === 0) return '';
  return input.replace(CONTROL_AND_LINE_SEP_RE, ' ').trim();
}

function isSafeExplicitSecretVariant(candidate) {
  if (typeof candidate !== 'string' || candidate.length < MIN_EXPLICIT_SECRET_LENGTH) {
    return false;
  }
  const lower = toAsciiLowerCase(candidate);
  if (lower === REDACTED_LOWER || REDACTED_LOWER.includes(lower) || lower.includes(REDACTED_LOWER)) {
    return false;
  }
  return true;
}

function rfc3986EncodeSafe(value) {
  if (!isWellFormedUtf8String(value)) return null;
  try {
    return encodeURIComponent(value).replace(
      /[!'()*]/g,
      (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
    );
  } catch {
    return null;
  }
}

function addEncodedSecretVariants(variants, candidate) {
  if (!isSafeExplicitSecretVariant(candidate)) return;
  variants.add(candidate);

  const jsonEscaped = JSON.stringify(candidate).slice(1, -1);
  if (isSafeExplicitSecretVariant(jsonEscaped)) {
    variants.add(jsonEscaped);
    if (jsonEscaped.includes('/')) {
      const jsonSlash = jsonEscaped.split('/').join('\\/');
      if (isSafeExplicitSecretVariant(jsonSlash)) variants.add(jsonSlash);
    }
  }
  if (candidate.includes('/')) {
    const slashEscaped = candidate.split('/').join('\\/');
    if (isSafeExplicitSecretVariant(slashEscaped)) variants.add(slashEscaped);
  }

  if (isWellFormedUtf8String(candidate)) {
    try {
      const urlEncodedUpper = encodeURIComponent(candidate);
      if (isSafeExplicitSecretVariant(urlEncodedUpper)) {
        variants.add(urlEncodedUpper);
        const urlEncodedLower = urlEncodedUpper.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase());
        if (isSafeExplicitSecretVariant(urlEncodedLower)) variants.add(urlEncodedLower);
      }
    } catch {
      // Ignore unencodable strings.
    }
    const rfc3986Upper = rfc3986EncodeSafe(candidate);
    if (rfc3986Upper !== null && isSafeExplicitSecretVariant(rfc3986Upper)) {
      variants.add(rfc3986Upper);
      const rfc3986Lower = rfc3986Upper.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase());
      if (isSafeExplicitSecretVariant(rfc3986Lower)) variants.add(rfc3986Lower);
    }
  }
}

function expandExplicitSecrets(extraSecrets) {
  if (extraSecrets === undefined || extraSecrets === null) return [];
  const list =
    typeof extraSecrets === 'string'
      ? [extraSecrets]
      : Array.isArray(extraSecrets)
        ? extraSecrets
        : typeof extraSecrets[Symbol.iterator] === 'function'
          ? [...extraSecrets]
          : [];
  if (list.length === 0) return [];

  const variants = new Set();
  for (const raw of list) {
    if (typeof raw !== 'string') continue;
    const trimmed = raw.trim();
    if (!isSafeExplicitSecretVariant(trimmed)) continue;

    if (isSafeExplicitSecretVariant(raw)) {
      addEncodedSecretVariants(variants, raw);
    }
    addEncodedSecretVariants(variants, trimmed);

    if (isWellFormedUtf8String(trimmed)) {
      const b64 = Buffer.from(trimmed, 'utf8').toString('base64');
      addEncodedSecretVariants(variants, b64);
    }
  }

  return [...variants].sort((a, b) => b.length - a.length);
}

function replaceExplicitSecretsLinear(input, extraSecrets) {
  const needles = expandExplicitSecrets(extraSecrets);
  if (needles.length === 0) return input;

  const spans = [];
  for (const needle of needles) {
    if (needle.length > input.length) continue;
    let pos = 0;
    while (pos <= input.length - needle.length) {
      const idx = input.indexOf(needle, pos);
      if (idx === -1) break;
      spans.push({ start: idx, end: idx + needle.length });
      pos = idx + needle.length;
    }
  }

  if (spans.length === 0) return input;

  spans.sort((a, b) => (a.start !== b.start ? a.start - b.start : b.end - a.end));
  const merged = [spans[0]];
  for (let i = 1; i < spans.length; i += 1) {
    const cur = spans[i];
    const last = merged[merged.length - 1];
    if (cur.start <= last.end) {
      if (cur.end > last.end) last.end = cur.end;
    } else {
      merged.push(cur);
    }
  }

  let out = '';
  let cursor = 0;
  for (const span of merged) {
    if (span.start > cursor) out += input.slice(cursor, span.start);
    out += REDACTED_PLACEHOLDER;
    cursor = span.end;
  }
  if (cursor < input.length) out += input.slice(cursor);
  return out;
}

function isLikelyStandaloneBasicCredential(core) {
  if (core.includes(REDACTED_PLACEHOLDER)) return true;
  if (core.length < 4) return false;
  if (SCHEME_PROSE_STOPWORDS.has(toAsciiLowerCase(core))) return false;
  if (PLAIN_PROSE_WORD_RE.test(core)) return false;
  return true;
}

/**
 * Null-safe, strictly linear O(N), ReDoS-safe secret redactor:
 * 1. Explicit secrets (`>= 6` chars, skipping `[REDACTED]` substrings) in raw, JSON-escaped,
 *    slash-escaped `\/`, uppercase `%2F`, lowercase `%2f`, and base64 forms BEFORE prefix patterns.
 * 2. `HMAC-SHA256 <key>:<sig>` (including interleaved `[REDACTED]` in key or sig and `\/`)
 *    while preserving `"HMAC-SHA256 [REDACTED]: ok"`, prose, JSON `\"`, and trailing `[.!?:]+`.
 * 3. `t=...,v1=...` headers and standalone/spaced `v1=<hex>` (including interleaved `[REDACTED]` + hex).
 * 4. HTTP `Authorization` / `Proxy-Authorization` `Basic`/`Token`/`Bearer` credentials and standalone
 *    `Bearer`/`Basic` tokens (preserving prose, JSON `\"`, and trailing `[.!?:]+`).
 * 5. Standalone Paymos credential prefixes (`pk_`, `rk_`, `sk_`, `rs_`, `whsec_`, `wgt_`) with
 *    non-alnum left boundary (`[^A-Za-z0-9]`), preserving `orders_test_`, `users_live_`, `Park_test_`,
 *    `pk_test_****.`, `pk_live_*`, bare scope words, JSON `\"`, and trailing `[.!?:]+`.
 */
export function redactSecrets(text, extraSecrets = []) {
  if (text === null || text === undefined) return '';
  const input = typeof text === 'string' ? text : String(text);
  if (input.length === 0) return '';

  // Pass 1: Explicit secrets (raw, JSON-escaped, uppercase/lowercase percent-encoded, base64).
  let output = replaceExplicitSecretsLinear(input, extraSecrets);

  // Pass 2: `HMAC-SHA256 <key>:<sig>` (requires non-whitespace immediately after `:`).
  output = output.replace(HMAC_AUTH_REDACT_RE, (fullMatch, scheme, ws, _keyPart, sigPart) => {
    const trailingMatch = TRAILING_SENTENCE_PUNCT_RE.exec(sigPart);
    const trailing = trailingMatch ? trailingMatch[1] : '';
    const sigCore = trailing ? sigPart.slice(0, -trailing.length) : sigPart;
    if (sigCore.length === 0) {
      return fullMatch;
    }
    return `${scheme}${ws}${REDACTED_PLACEHOLDER}${trailing}`;
  });

  // Pass 3a: `t=...,v1=...[,v1=...]` webhook signature headers.
  output = output.replace(WEBHOOK_HEADER_PAIR_RE, (_full, lead, tsPart, sigsPart) => {
    const trailingMatch = TRAILING_SENTENCE_PUNCT_RE.exec(sigsPart);
    const trailing = trailingMatch ? trailingMatch[1] : '';
    const coreSigs = trailing ? sigsPart.slice(0, -trailing.length) : sigsPart;
    const redactedSigs = coreSigs.replace(
      WEBHOOK_V_SEGMENT_RE,
      (_segFull, prefix) => `${prefix}${REDACTED_PLACEHOLDER}`,
    );
    return `${lead}${tsPart}${redactedSigs}${trailing}`;
  });

  // Pass 3b: Standalone or spaced `v1 = <hex>` (and interleaved `[REDACTED]` + hex).
  output = output.replace(WEBHOOK_V1_REDACT_RE, (fullMatch, lead, keyName, sigVal) => {
    const hasRedacted = sigVal.includes(REDACTED_PLACEHOLDER);
    const hexOnly = hasRedacted ? sigVal.split(REDACTED_PLACEHOLDER).join('') : sigVal;
    if (hasRedacted) {
      if (hexOnly.length === 0) return fullMatch;
      return `${lead}${keyName}=${REDACTED_PLACEHOLDER}`;
    }
    if (hexOnly.length < 16) return fullMatch;
    return `${lead}${keyName}=${REDACTED_PLACEHOLDER}`;
  });

  // Pass 4a: Explicit `Authorization` / `Proxy-Authorization` Basic/Token/Bearer credentials.
  output = output.replace(
    AUTH_HEADER_SCHEME_REDACT_RE,
    (fullMatch, headerName, sep, scheme, ws, token) => {
      const trailingMatch = TRAILING_SENTENCE_PUNCT_RE.exec(token);
      const trailing = trailingMatch ? trailingMatch[1] : '';
      const core = trailing ? token.slice(0, -trailing.length) : token;
      if (core.length === 0) return fullMatch;
      if (core === REDACTED_PLACEHOLDER) {
        return `${headerName}${sep}${scheme}${ws}${REDACTED_PLACEHOLDER}${trailing}`;
      }
      if (SCHEME_PROSE_STOPWORDS.has(toAsciiLowerCase(core))) {
        return fullMatch;
      }
      return `${headerName}${sep}${scheme}${ws}${REDACTED_PLACEHOLDER}${trailing}`;
    },
  );

  // Pass 4b: Standalone `Bearer <token>` and `Basic <token>` credentials.
  output = output.replace(STANDALONE_SCHEME_REDACT_RE, (fullMatch, scheme, ws, token) => {
    const trailingMatch = TRAILING_SENTENCE_PUNCT_RE.exec(token);
    const trailing = trailingMatch ? trailingMatch[1] : '';
    const core = trailing ? token.slice(0, -trailing.length) : token;
    if (core.length === 0) return fullMatch;
    if (core === REDACTED_PLACEHOLDER) return `${scheme}${ws}${REDACTED_PLACEHOLDER}${trailing}`;
    const lowerScheme = toAsciiLowerCase(scheme);
    if (lowerScheme === 'basic') {
      if (!isLikelyStandaloneBasicCredential(core)) return fullMatch;
      return `${scheme}${ws}${REDACTED_PLACEHOLDER}${trailing}`;
    }
    if (SCHEME_PROSE_STOPWORDS.has(toAsciiLowerCase(core))) {
      return fullMatch;
    }
    if (core.length < 4 && !core.includes(REDACTED_PLACEHOLDER)) {
      return fullMatch;
    }
    return `${scheme}${ws}${REDACTED_PLACEHOLDER}${trailing}`;
  });

  // Pass 5: Standalone Paymos credential prefixes (`pk_`, `rk_`, `sk_`, `rs_`, `whsec_`, `wgt_`).
  output = output.replace(CREDENTIAL_TOKEN_REDACT_RE, (fullMatch, lead, token) => {
    const trailingMatch = TRAILING_SENTENCE_PUNCT_RE.exec(token);
    const trailing = trailingMatch ? trailingMatch[1] : '';
    const core = trailing ? token.slice(0, -trailing.length) : token;
    if (BARE_SCOPE_WORD_RE.test(core)) {
      return fullMatch;
    }
    const suffix = core.replace(TOKEN_PREFIX_ONLY_RE, '');
    if (!HAS_ALNUM_RE.test(suffix)) {
      return fullMatch;
    }
    return `${lead}${REDACTED_PLACEHOLDER}${trailing}`;
  });

  return output;
}

/**
 * Masks a Paymos public API key (`pk_test_*`, `pk_live_*`, `rk_test_*`, `rk_live_*`).
 * Fails closed to `'****'` on empty values, secrets, control characters, ANSI escapes, or non-ASCII.
 */
export function maskKey(apiKey) {
  if (
    typeof apiKey !== 'string' ||
    apiKey.length === 0 ||
    CONTROL_OR_C1_RE.test(apiKey) ||
    NON_PRINTABLE_ASCII_RE.test(apiKey) ||
    !isWellFormedUtf8String(apiKey)
  ) {
    return '****';
  }
  for (const prefix of PUBLIC_KEY_MASK_PREFIXES) {
    if (apiKey.startsWith(prefix) && apiKey.length > prefix.length) {
      return `${prefix}****`;
    }
  }
  return '****';
}

/**
 * Strictly parses a Paymos Hosted Checkout URL.
 * Accepts ONLY `https://checkout.paymos.io/invoice/{safeId}` and `https://pay.paymos.io/i/{safeId}`
 * where `{safeId}` matches `^[A-Za-z0-9_-]{1,128}$` and contains no non-alnum-anchored secret prefixes.
 */
export function parseSafeCheckoutUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || rawUrl.length === 0 || rawUrl.length > MAX_URL_LENGTH) {
    return null;
  }
  if (rawUrl !== rawUrl.trim() || !isWellFormedUtf8String(rawUrl)) {
    return null;
  }
  if (
    NON_PRINTABLE_ASCII_RE.test(rawUrl) ||
    CONTROL_OR_C1_RE.test(rawUrl) ||
    rawUrl.includes('\\') ||
    rawUrl.includes('?') ||
    rawUrl.includes('#') ||
    rawUrl.includes('@') ||
    rawUrl.includes('%')
  ) {
    return null;
  }
  if (!rawUrl.startsWith('https://')) {
    return null;
  }

  const afterScheme = rawUrl.slice('https://'.length);
  const slashIdx = afterScheme.indexOf('/');
  if (slashIdx <= 0) {
    return null;
  }
  const rawAuthority = afterScheme.slice(0, slashIdx);
  const rawPath = afterScheme.slice(slashIdx);

  if (
    rawAuthority.includes(':') ||
    rawAuthority.includes('@') ||
    rawAuthority.includes('[') ||
    rawAuthority.includes(']')
  ) {
    return null;
  }
  if (rawPath.includes('//') || DOT_SEGMENT_RE.test(rawPath)) {
    return null;
  }

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return null;
  }

  if (
    parsed.protocol !== 'https:' ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.port !== '' ||
    parsed.search !== '' ||
    parsed.hash !== ''
  ) {
    return null;
  }

  const host = parsed.hostname;
  if (rawAuthority !== host || parsed.pathname !== rawPath || parsed.href !== rawUrl) {
    return null;
  }

  let match = null;
  let origin = null;
  if (host === 'checkout.paymos.io') {
    match = CHECKOUT_INVOICE_PATH_RE.exec(rawPath);
    origin = PAYMOS_CHECKOUT_ORIGIN;
  } else if (host === 'pay.paymos.io') {
    match = PAY_SHORT_PATH_RE.exec(rawPath);
    origin = PAYMOS_SHORT_CHECKOUT_ORIGIN;
  } else {
    return null;
  }

  if (!match) {
    return null;
  }

  const invoiceId = match[1];
  if (NON_ALNUM_SECRET_PREFIX_RE.test(invoiceId)) {
    return null;
  }

  return Object.freeze({
    origin,
    hostname: host,
    invoiceId,
    href: parsed.href,
  });
}

export function isSafeCheckoutUrl(rawUrl) {
  return parseSafeCheckoutUrl(rawUrl) !== null;
}

// ── Depth-Bounded, Prototype-Pollution-Safe JSON Parser ──

export class UnsafeJsonKeyError extends Error {
  constructor(key) {
    super(`Forbidden prototype-polluting key '${key}' is not allowed in JSON payloads.`);
    this.name = 'UnsafeJsonKeyError';
    this.forbiddenKey = key;
  }
}

export class JsonNestingDepthError extends Error {
  constructor(maxDepth) {
    super(`JSON nesting depth exceeds maximum allowed depth (${maxDepth}).`);
    this.name = 'JsonNestingDepthError';
    this.maxDepth = maxDepth;
  }
}

export function assertSafeJsonNestingDepth(jsonText, maxDepth = DEFAULT_MAX_JSON_DEPTH) {
  if (typeof maxDepth !== 'number' || !Number.isInteger(maxDepth) || maxDepth < 1) {
    throw new RangeError('maxDepth must be a positive integer.');
  }
  if (typeof jsonText !== 'string') {
    throw new TypeError('jsonText must be a string.');
  }

  let depth = 0;
  let inString = false;
  let escaped = false;

  for (let i = 0; i < jsonText.length; i += 1) {
    const code = jsonText.charCodeAt(i);
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (code === 0x5c) {
        escaped = true;
      } else if (code === 0x22) {
        inString = false;
      }
      continue;
    }
    if (code === 0x22) {
      inString = true;
      continue;
    }
    if (code === 0x7b || code === 0x5b) {
      depth += 1;
      if (depth > maxDepth) {
        throw new JsonNestingDepthError(maxDepth);
      }
    } else if (code === 0x7d || code === 0x5d) {
      if (depth > 0) depth -= 1;
    }
  }
}

export function safeJsonParse(jsonText, maxDepth = DEFAULT_MAX_JSON_DEPTH) {
  assertSafeJsonNestingDepth(jsonText, maxDepth);
  return JSON.parse(jsonText, (key, value) => {
    if (key !== '' && FORBIDDEN_OBJECT_KEYS.has(key)) {
      throw new UnsafeJsonKeyError(key);
    }
    return value;
  });
}

// ── Strict RFC 9457 ProblemDetails Parser, Builder & Error Hierarchy ──

export function isSafeCode(code, secrets = []) {
  if (typeof code !== 'string' || !SAFE_CODE_RE.test(code)) {
    return false;
  }
  if (NON_ALNUM_SECRET_PREFIX_RE.test(code)) {
    return false;
  }
  if (redactSecrets(code, secrets) !== code) {
    return false;
  }
  return true;
}

function decodePercentRunsUtf8Strict(value) {
  return value.replace(PERCENT_HEX_RUN_RE, (run) => {
    const count = run.length / 3;
    const bytes = new Uint8Array(count);
    for (let i = 0; i < count; i += 1) {
      bytes[i] = Number.parseInt(run.slice(i * 3 + 1, i * 3 + 3), 16);
    }
    return fatalUtf8Decoder.decode(bytes);
  });
}

/**
 * Strictly validates an RFC 9457 `type` URI against RFC 3986 and Paymos's origin allowlist:
 * ONLY `"about:blank"` or a clean printable-ASCII `https://paymos.io/...` URI (no second `#`,
 * no userinfo, no explicit `:port`, no control/C1/non-ASCII chars raw or percent-encoded,
 * no invalid UTF-8 percent-escapes, no dot-segment or percent-encoded traversal, no disallowed
 * RFC 3986 delimiters, and no raw or percent-encoded credential prefixes / embedded secrets).
 */
export function isValidTypeUri(rawType, secrets = []) {
  if (typeof rawType !== 'string') return false;
  if (rawType === 'about:blank') return true;
  if (
    rawType.length === 0 ||
    rawType.length > MAX_PROBLEM_STRING_LEN ||
    !isWellFormedUtf8String(rawType) ||
    PROBLEM_URI_DISALLOWED_RE.test(rawType) ||
    PROBLEM_URI_BAD_PERCENT_RE.test(rawType) ||
    !rawType.startsWith('https://paymos.io') ||
    rawType.includes('@') ||
    rawType.indexOf('#') !== rawType.lastIndexOf('#') ||
    PROBLEM_URI_TRAVERSAL_RE.test(rawType)
  ) {
    return false;
  }

  const afterScheme = rawType.slice('https://'.length);
  const sepIdx = afterScheme.search(/[/?#]/);
  const rawAuthority = sepIdx === -1 ? afterScheme : afterScheme.slice(0, sepIdx);
  if (rawAuthority !== 'paymos.io') {
    return false;
  }

  const rawPathAndRest = sepIdx === -1 ? '/' : afterScheme.slice(sepIdx);
  const pathStopIdx = rawPathAndRest.search(/[?#]/);
  const rawPath = pathStopIdx === -1 ? rawPathAndRest : rawPathAndRest.slice(0, pathStopIdx);
  if (rawPath.includes('//') || DOT_SEGMENT_RE.test(rawPath)) {
    return false;
  }

  let parsed;
  try {
    parsed = new URL(rawType);
  } catch {
    return false;
  }

  if (
    parsed.protocol !== 'https:' ||
    parsed.hostname !== 'paymos.io' ||
    parsed.port !== '' ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.pathname.includes('//') ||
    DOT_SEGMENT_RE.test(parsed.pathname)
  ) {
    return false;
  }

  if (NON_ALNUM_SECRET_PREFIX_RE.test(rawType) || redactSecrets(rawType, secrets) !== rawType) {
    return false;
  }

  let decoded;
  try {
    decoded = decodePercentRunsUtf8Strict(rawType);
  } catch {
    return false;
  }

  if (
    CONTROL_OR_C1_RE.test(decoded) ||
    NON_ALNUM_SECRET_PREFIX_RE.test(decoded) ||
    redactSecrets(decoded, secrets) !== decoded
  ) {
    return false;
  }

  return true;
}

/**
 * Redacts secrets, strips control chars, and truncates safely without ever splitting
 * a UTF-16 surrogate pair.
 */
function sanitizeBound(value, maxLen, secrets = []) {
  const clean = scrubControlChars(redactSecrets(value, secrets));
  if (clean.length <= maxLen) return clean;
  let cut = Math.max(0, maxLen - 1);
  if (cut > 0) {
    const lastCode = clean.charCodeAt(cut - 1);
    if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
      cut -= 1;
    }
  }
  return `${clean.slice(0, cut)}\u2026`;
}

/**
 * Sanitizes FIRST (redacts secrets and strips C0/DEL/C1/U+2028-U+2029), THEN checks emptiness.
 */
function sanitizeNonEmptyText(rawValue, maxLen, secrets = []) {
  if (typeof rawValue !== 'string') return undefined;
  const clean = sanitizeBound(rawValue, maxLen, secrets);
  return clean.length > 0 ? clean : undefined;
}

function sanitizeProblemErrorItems(rawErrors, secrets = []) {
  const cleaned = [];
  const limit = Math.min(rawErrors.length, MAX_PROBLEM_ERRORS);
  for (let i = 0; i < limit; i += 1) {
    const item = rawErrors[i];
    if (item === null || typeof item !== 'object' || Array.isArray(item)) {
      continue;
    }
    const itemCode = isSafeCode(item.code, secrets) ? item.code : undefined;
    const itemMessage = sanitizeNonEmptyText(item.message, MAX_PROBLEM_STRING_LEN, secrets);
    let itemField;
    if (item.field === null) {
      itemField = null;
    } else if (typeof item.field === 'string') {
      itemField = sanitizeNonEmptyText(item.field, MAX_PROBLEM_CODE_LEN, secrets);
    }

    if (itemCode !== undefined || itemMessage !== undefined) {
      const entry = {};
      if (itemCode !== undefined) entry.code = itemCode;
      if (itemField !== undefined) entry.field = itemField;
      if (itemMessage !== undefined) entry.message = itemMessage;
      cleaned.push(entry);
    }
  }
  return cleaned;
}

/**
 * Strictly parses an RFC 9457 `ProblemDetails` JSON payload:
 * - UTF-8 byte cap (`maxBodyBytes`, default 64 KiB) checked before `JSON.parse`.
 * - Enforces `status` strictly in `400..599`.
 * - Enforces `isSafeCode` on `code` and `errors[].code`.
 * - Enforces RFC 3986 `isValidTypeUri` allowlist on `type`.
 * - Sanitizes every text field BEFORE checking emptiness.
 * - Rejects prototype-polluting keys and nesting depth > 64.
 */
export function parseProblemDetails(rawBody, options = {}) {
  const maxBodyBytes =
    options.maxBodyBytes === undefined ? MAX_PROBLEM_BODY_BYTES : options.maxBodyBytes;
  if (
    typeof maxBodyBytes !== 'number' ||
    !Number.isSafeInteger(maxBodyBytes) ||
    maxBodyBytes < 1 ||
    maxBodyBytes > MAX_PROBLEM_BODY_BYTES
  ) {
    throw new RangeError(
      `maxBodyBytes must be an integer between 1 and ${MAX_PROBLEM_BODY_BYTES}.`,
    );
  }

  if (typeof rawBody !== 'string' || !isWellFormedUtf8String(rawBody) || rawBody.trim() === '') {
    return null;
  }
  if (rawBody.length > maxBodyBytes || Buffer.byteLength(rawBody, 'utf8') > maxBodyBytes) {
    return null;
  }

  let parsed;
  try {
    parsed = safeJsonParse(rawBody, DEFAULT_MAX_JSON_DEPTH);
  } catch {
    return null;
  }

  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return null;
  }

  let status;
  if (parsed.status !== undefined) {
    if (
      typeof parsed.status !== 'number' ||
      !Number.isInteger(parsed.status) ||
      parsed.status < 400 ||
      parsed.status > 599
    ) {
      return null;
    }
    status = parsed.status;
  } else if (options.fallbackStatus !== undefined) {
    if (
      typeof options.fallbackStatus !== 'number' ||
      !Number.isInteger(options.fallbackStatus) ||
      options.fallbackStatus < 400 ||
      options.fallbackStatus > 599
    ) {
      return null;
    }
    status = options.fallbackStatus;
  }

  const secrets = Array.isArray(options.secrets) ? options.secrets : [];

  const type = isValidTypeUri(parsed.type, secrets) ? parsed.type : undefined;
  const title = sanitizeNonEmptyText(parsed.title, MAX_PROBLEM_STRING_LEN, secrets);
  const detail = sanitizeNonEmptyText(parsed.detail, MAX_PROBLEM_STRING_LEN, secrets);
  const code = isSafeCode(parsed.code, secrets) ? parsed.code : undefined;
  const instance = sanitizeNonEmptyText(parsed.instance, MAX_PROBLEM_STRING_LEN, secrets);
  const traceId = sanitizeNonEmptyText(parsed.trace_id, MAX_PROBLEM_CODE_LEN, secrets);

  let field;
  if (parsed.field === null) {
    field = null;
  } else if (typeof parsed.field === 'string') {
    field = sanitizeNonEmptyText(parsed.field, MAX_PROBLEM_CODE_LEN, secrets);
  }

  let errors;
  if (Array.isArray(parsed.errors)) {
    const sanitizedErrors = sanitizeProblemErrorItems(parsed.errors, secrets);
    if (sanitizedErrors.length > 0) {
      errors = sanitizedErrors;
    }
  }

  if (
    type === undefined &&
    title === undefined &&
    status === undefined &&
    detail === undefined &&
    code === undefined &&
    errors === undefined
  ) {
    return null;
  }

  const result = {};
  if (type !== undefined) result.type = type;
  if (title !== undefined) result.title = title;
  if (status !== undefined) result.status = status;
  if (detail !== undefined) result.detail = detail;
  if (code !== undefined) result.code = code;
  if (instance !== undefined) result.instance = instance;
  if (field !== undefined) result.field = field;
  if (errors !== undefined) result.errors = errors;
  if (traceId !== undefined) result.trace_id = traceId;
  return result;
}

/**
 * Constructs a strictly compliant RFC 9457 `ProblemDetails` document using
 * Paymos's canonical error URI (`https://paymos.io/docs/errors/codes#<code>`).
 */
export function createProblemDetails(input) {
  if (
    !input ||
    typeof input.status !== 'number' ||
    !Number.isInteger(input.status) ||
    input.status < 400 ||
    input.status > 599
  ) {
    throw new RangeError('ProblemDetails status must be an integer HTTP error status (400-599).');
  }
  const secrets = Array.isArray(input.secrets) ? input.secrets : [];
  const safeCode = isSafeCode(input.code, secrets) ? input.code : 'internal_error';
  const title =
    sanitizeNonEmptyText(input.title, MAX_PROBLEM_STRING_LEN, secrets) || `HTTP ${input.status}`;
  const detail = sanitizeNonEmptyText(input.detail, MAX_PROBLEM_STRING_LEN, secrets) || title;

  const doc = {
    type: `${PAYMOS_PROBLEM_TYPE_BASE}${safeCode}`,
    title,
    status: input.status,
    detail,
    code: safeCode,
  };

  if (input.field === null) {
    doc.field = null;
  } else if (typeof input.field === 'string') {
    const cleanField = sanitizeNonEmptyText(input.field, MAX_PROBLEM_CODE_LEN, secrets);
    if (cleanField !== undefined) doc.field = cleanField;
  }

  if (Array.isArray(input.errors)) {
    const cleaned = sanitizeProblemErrorItems(input.errors, secrets);
    if (cleaned.length > 0) doc.errors = cleaned;
  }

  const cleanInstance = sanitizeNonEmptyText(input.instance, MAX_PROBLEM_STRING_LEN, secrets);
  if (cleanInstance !== undefined) doc.instance = cleanInstance;

  const cleanTraceId = sanitizeNonEmptyText(input.traceId, MAX_PROBLEM_CODE_LEN, secrets);
  if (cleanTraceId !== undefined) doc.trace_id = cleanTraceId;

  const category = getHttpErrorCategory(input.status);
  if (category !== undefined) doc.category = category;

  return doc;
}

export class PaymosError extends Error {
  constructor(message, options = {}) {
    const secrets = Array.isArray(options)
      ? options
      : Array.isArray(options?.secrets)
        ? options.secrets
        : [];
    super(sanitizeBound(String(message ?? 'Paymos error.'), MAX_PROBLEM_STRING_LEN, secrets));
    this.name = new.target.name;
  }

  toJSON() {
    return {
      name: this.name,
      message: this.message,
    };
  }
}

Object.defineProperty(PaymosError.prototype, Symbol.for('nodejs.util.inspect.custom'), {
  value: function inspectPaymosError() {
    return `${this.name}: ${this.message}`;
  },
  configurable: true,
  writable: true,
});

export class PaymosConfigurationError extends PaymosError {}

export class PaymosWebhookError extends PaymosError {
  constructor(reason, message, options = {}) {
    super(message, options);
    this.reason = reason;
  }
}

export class PaymosApiError extends PaymosError {
  constructor(status, rawBody, options = {}) {
    const secrets = Array.isArray(options)
      ? options
      : Array.isArray(options?.secrets)
        ? options.secrets
        : [];
    const safeStatus =
      typeof status === 'number' && Number.isInteger(status) && status >= 400 && status <= 599
        ? status
        : 500;
    const problem = parseProblemDetails(typeof rawBody === 'string' ? rawBody : '', {
      secrets,
      fallbackStatus: safeStatus,
    });
    const code = (problem && problem.code) || getHttpErrorCategory(safeStatus) || 'api_error';
    const summary =
      (problem && (problem.detail || problem.title)) || `Paymos API returned HTTP ${safeStatus}.`;
    super(`Paymos API error (HTTP ${safeStatus}): ${summary}`, { secrets });
    this.status = safeStatus;
    this.code = code;
    this.problem = problem;
    this.category = getHttpErrorCategory(safeStatus);
  }

  toJSON() {
    return {
      name: this.name,
      status: this.status,
      code: this.code,
      message: this.message,
    };
  }
}
