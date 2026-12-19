import crypto from 'crypto';
import { PAYMOS_AUTH_SCHEME, PAYMOS_TIMESTAMP_HEADER } from './catalog.js';
import {
  NON_ALNUM_SECRET_PREFIX_RE,
  isWellFormedUtf8String,
} from './security.js';

export const MAX_URL_LENGTH = 2_048;
export const MAX_PERCENT_DECODE_PASSES = 6;
export const MAX_UNIX_TIMESTAMP = 999_999_999_999;

const CONTROL_OR_C1_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
const NON_PRINTABLE_ASCII_RE = /[^\x21-\x7e]/;
const RFC3986_DISALLOWED_CHARS_RE = /[{}[\]|^<>"'`]/;
const BAD_PERCENT_ESCAPE_RE = /%(?![0-9A-Fa-f]{2})/;
const PERCENT_HEX_PAIR_RE = /%[0-9A-Fa-f]{2}/;
const PERCENT_HEX_RUN_RE = /(?:%[0-9A-Fa-f]{2})+/g;
const POSITIVE_UNIX_TS_RE = /^[1-9]\d{0,11}$/;
const HTTP_METHOD_RE = /^[A-Za-z]+$/;
const FORBIDDEN_API_KEY_PREFIX_RE = /^(?:sk|rs|whsec|wgt)_/i;
const FORBIDDEN_SECRET_PREFIX_RE = /^(?:rs|pk|rk|whsec|wgt)_/i;

const fatalUtf8Decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function compareAscii(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * RFC 3986 percent-encoding (additionally encodes `!`, `'`, `(`, `)`, `*`).
 */
export function rfc3986Encode(value) {
  if (typeof value !== 'string' || !isWellFormedUtf8String(value)) {
    throw new TypeError('Input must be a well-formed UTF-8 string.');
  }
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

/**
 * Decodes one percent-encoding pass over every contiguous `%HH` run using fatal UTF-8 decoding.
 * Preserves multi-byte UTF-8 and astral-plane surrogate pairs without truncation, and leaves
 * unrelated literal `%` characters untouched.
 */
function decodePercentPassUtf8(value) {
  let changed = false;
  const decoded = value.replace(PERCENT_HEX_RUN_RE, (run) => {
    changed = true;
    const byteCount = run.length / 3;
    const bytes = new Uint8Array(byteCount);
    for (let i = 0; i < byteCount; i += 1) {
      bytes[i] = Number.parseInt(run.slice(i * 3 + 1, i * 3 + 3), 16);
    }
    try {
      return fatalUtf8Decoder.decode(bytes);
    } catch {
      throw new TypeError('Request URL contains invalid UTF-8 percent-encoding.');
    }
  });
  return { decoded, changed };
}

function buildActiveSecretNeedles(apiSecret) {
  if (typeof apiSecret !== 'string') return [];
  const trimmed = apiSecret.trim();
  if (trimmed.length === 0) return [];
  const needles = new Set([apiSecret, trimmed]);
  if (trimmed.length >= 6 && isWellFormedUtf8String(trimmed)) {
    needles.add(Buffer.from(trimmed, 'utf8').toString('base64'));
  }
  return [...needles];
}

function containsActiveSecret(value, activeSecretNeedles) {
  if (!activeSecretNeedles || activeSecretNeedles.length === 0) return false;
  for (let i = 0; i < activeSecretNeedles.length; i += 1) {
    const needle = activeSecretNeedles[i];
    if (needle.length > 0 && value.includes(needle)) {
      return true;
    }
  }
  return false;
}

function assertSegmentSafeAtPass(segment, pass, kind, activeSecretNeedles) {
  if (CONTROL_OR_C1_RE.test(segment)) {
    throw new TypeError(`Request ${kind} contains disallowed control characters.`);
  }
  if (!isWellFormedUtf8String(segment)) {
    throw new TypeError(`Request ${kind} contains invalid UTF-8.`);
  }
  if (segment.includes('\\')) {
    throw new TypeError(`Request ${kind} must not contain backslashes.`);
  }
  if (segment.includes('..')) {
    throw new TypeError(`Request ${kind} must not contain '..' traversal sequences.`);
  }
  if (kind === 'path') {
    if (
      segment === '.' ||
      segment === '..' ||
      segment.includes('/') ||
      segment.includes('?') ||
      segment.includes('#')
    ) {
      throw new TypeError('Request path segment contains disallowed traversal or delimiter characters.');
    }
    if (pass === 0 && RFC3986_DISALLOWED_CHARS_RE.test(segment)) {
      throw new TypeError('Request path contains RFC 3986 disallowed characters.');
    }
  } else if (kind === 'query') {
    if (pass === 0) {
      if (segment.includes('#') || segment.includes('?')) {
        throw new TypeError("Request query segment must not contain '?' or '#'.");
      }
      if (RFC3986_DISALLOWED_CHARS_RE.test(segment)) {
        throw new TypeError('Request query contains RFC 3986 disallowed characters.');
      }
    }
  }

  if (NON_ALNUM_SECRET_PREFIX_RE.test(segment)) {
    throw new TypeError(`Request ${kind} must not contain Paymos credential prefixes.`);
  }
  if (containsActiveSecret(segment, activeSecretNeedles)) {
    throw new TypeError(`Request ${kind} must not contain the active API secret.`);
  }
}

/**
 * Inspects a single path segment or query token across pass 0 (raw wire form) and
 * up to 6 percent-decoding passes. Returns the per-pass snapshots (length 7, passes 0..6)
 * so callers can also inspect the reassembled decoded path/query for cross-delimiter secrets.
 */
function inspectSegmentMultiPass(rawSegment, kind, activeSecretNeedles) {
  if (BAD_PERCENT_ESCAPE_RE.test(rawSegment)) {
    throw new TypeError(`Request ${kind} contains a malformed percent-escape.`);
  }

  assertSegmentSafeAtPass(rawSegment, 0, kind, activeSecretNeedles);

  const states = [rawSegment];
  let current = rawSegment;
  for (let pass = 1; pass <= MAX_PERCENT_DECODE_PASSES; pass += 1) {
    if (PERCENT_HEX_PAIR_RE.test(current)) {
      const { decoded, changed } = decodePercentPassUtf8(current);
      if (changed) {
        current = decoded;
        assertSegmentSafeAtPass(current, pass, kind, activeSecretNeedles);
      }
    }
    states.push(current);
  }

  // Fail closed if percent-encoding still remains after 6 passes.
  if (PERCENT_HEX_PAIR_RE.test(current)) {
    throw new TypeError(
      `Request ${kind} contains deeply nested percent-encoding (> ${MAX_PERCENT_DECODE_PASSES} passes).`,
    );
  }

  return states;
}

/**
 * Strictly validates a Paymos API request path (e.g. `/v1/invoices`, `/v1/invoices/inv_123`).
 * Performs segment-by-segment multi-pass percent inspection (passes 0..6, failing closed if >6)
 * AND checks the reassembled decoded path at every pass against active secrets & credential prefixes.
 */
export function validateApiPath(rawPath, options = {}) {
  if (
    typeof rawPath !== 'string' ||
    rawPath.length === 0 ||
    rawPath.length > MAX_URL_LENGTH ||
    !rawPath.startsWith('/') ||
    rawPath.includes('//') ||
    NON_PRINTABLE_ASCII_RE.test(rawPath) ||
    CONTROL_OR_C1_RE.test(rawPath) ||
    RFC3986_DISALLOWED_CHARS_RE.test(rawPath) ||
    rawPath.includes('?') ||
    rawPath.includes('#') ||
    rawPath.includes('\\')
  ) {
    throw new TypeError(
      "Request path must start with '/' and contain printable RFC 3986 ASCII without '//', '?', '#', '\\', or control characters.",
    );
  }

  const activeSecretNeedles = buildActiveSecretNeedles(options.apiSecret);
  if (NON_ALNUM_SECRET_PREFIX_RE.test(rawPath) || containsActiveSecret(rawPath, activeSecretNeedles)) {
    throw new TypeError('Request path must not contain Paymos secrets or credential prefixes.');
  }

  const segments = rawPath.slice(1).split('/');
  const segmentStates = [];
  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i];
    if (seg.length === 0 && rawPath !== '/') {
      throw new TypeError('Request path must not contain empty path segments.');
    }
    if (seg.length > 0) {
      segmentStates.push(inspectSegmentMultiPass(seg, 'path', activeSecretNeedles));
    } else {
      segmentStates.push(new Array(MAX_PERCENT_DECODE_PASSES + 1).fill(''));
    }
  }

  // Also check reassembled decoded path at each pass (catches cross-delimiter secrets like 'foo/bar').
  for (let pass = 0; pass <= MAX_PERCENT_DECODE_PASSES; pass += 1) {
    const reassembled = `/${segmentStates.map((s) => s[pass]).join('/')}`;
    if (
      NON_ALNUM_SECRET_PREFIX_RE.test(reassembled) ||
      containsActiveSecret(reassembled, activeSecretNeedles)
    ) {
      throw new TypeError('Request path must not contain Paymos secrets or credential prefixes.');
    }
  }

  return rawPath;
}

/**
 * Validates and normalizes a raw Paymos query string (with or without leading `?`).
 * Rejects lone `"?"`, duplicate `'?'`, empty `&` segments, `#`, `\`, `..`, control chars
 * (raw or percent-encoded C0/DEL/C1/U+2028-U+2029), RFC 3986 disallowed chars, secret prefixes,
 * active `apiSecret` (including cross-delimiter secrets), malformed `%`, and >6 nested passes.
 */
export function validateRawQuery(rawQuery, options = {}) {
  if (rawQuery === undefined || rawQuery === null || rawQuery === '') {
    return '';
  }
  if (typeof rawQuery !== 'string') {
    throw new TypeError('Request query must be a string.');
  }
  if (rawQuery === '?') {
    throw new TypeError("Request query must not be a lone '?'.");
  }
  if (
    rawQuery.length > MAX_URL_LENGTH ||
    NON_PRINTABLE_ASCII_RE.test(rawQuery) ||
    CONTROL_OR_C1_RE.test(rawQuery) ||
    RFC3986_DISALLOWED_CHARS_RE.test(rawQuery) ||
    rawQuery.includes('#') ||
    rawQuery.includes('\\')
  ) {
    throw new TypeError(
      "Request query must contain printable RFC 3986 ASCII without whitespace, '#', '\\', or control characters.",
    );
  }

  const body = rawQuery.startsWith('?') ? rawQuery.slice(1) : rawQuery;
  if (body.length === 0 || body.includes('?')) {
    throw new TypeError("Request query must not contain empty or duplicate '?' characters.");
  }

  const activeSecretNeedles = buildActiveSecretNeedles(options.apiSecret);
  if (NON_ALNUM_SECRET_PREFIX_RE.test(body) || containsActiveSecret(body, activeSecretNeedles)) {
    throw new TypeError('Request query must not contain Paymos secrets or credential prefixes.');
  }

  const pairs = body.split('&');
  const pairStates = [];
  for (let i = 0; i < pairs.length; i += 1) {
    const pair = pairs[i];
    if (pair.length === 0) {
      throw new TypeError("Request query must not contain empty '&' segments.");
    }
    const eqIdx = pair.indexOf('=');
    if (eqIdx === 0) {
      throw new TypeError('Request query parameter key must not be empty.');
    }
    if (eqIdx === -1) {
      const kStates = inspectSegmentMultiPass(pair, 'query', activeSecretNeedles);
      pairStates.push({ hasEq: false, key: kStates, val: null });
    } else {
      const keyPart = pair.slice(0, eqIdx);
      const valPart = pair.slice(eqIdx + 1);
      const kStates = inspectSegmentMultiPass(keyPart, 'query', activeSecretNeedles);
      const vStates =
        valPart.length > 0
          ? inspectSegmentMultiPass(valPart, 'query', activeSecretNeedles)
          : new Array(MAX_PERCENT_DECODE_PASSES + 1).fill('');
      pairStates.push({ hasEq: true, key: kStates, val: vStates });
    }
  }

  // Also check reassembled decoded query at each pass (catches cross-delimiter secrets like 'my=secret' or 'a&b=1').
  for (let pass = 0; pass <= MAX_PERCENT_DECODE_PASSES; pass += 1) {
    const reassembled = pairStates
      .map((p) => (p.hasEq ? `${p.key[pass]}=${p.val[pass]}` : p.key[pass]))
      .join('&');
    if (
      NON_ALNUM_SECRET_PREFIX_RE.test(reassembled) ||
      containsActiveSecret(reassembled, activeSecretNeedles) ||
      containsActiveSecret(`?${reassembled}`, activeSecretNeedles)
    ) {
      throw new TypeError('Request query must not contain Paymos secrets or credential prefixes.');
    }
  }

  return `?${body}`;
}

/**
 * Encodes a single URI path segment using RFC 3986 rules, rejecting whitespace-only segments,
 * traversal, delimiters, control characters, and credential prefixes.
 */
export function encodePathSegment(value, label = 'identifier') {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.trim().length === 0 ||
    value === '.' ||
    value === '..' ||
    value.includes('..') ||
    !isWellFormedUtf8String(value) ||
    CONTROL_OR_C1_RE.test(value) ||
    /[/?#\\]/.test(value) ||
    NON_ALNUM_SECRET_PREFIX_RE.test(value)
  ) {
    throw new TypeError(
      `${label} must be a non-empty, non-whitespace path segment without '/', '\\', '?', '#', '..', control characters, or credential prefixes.`,
    );
  }
  const encoded = rfc3986Encode(value);
  inspectSegmentMultiPass(encoded, 'path', []);
  return encoded;
}

function normalizeQueryScalar(key, value) {
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new TypeError(`Paymos query parameter number must be finite for '${key}'.`);
    }
    return String(value);
  }
  if (typeof value !== 'string') {
    throw new TypeError(`Paymos query parameter value must be a string or finite number for '${key}'.`);
  }
  if (value === '' || !isWellFormedUtf8String(value) || CONTROL_OR_C1_RE.test(value)) {
    throw new TypeError(`Invalid Paymos query parameter value for '${key}'.`);
  }
  return value;
}

function validateQueryKey(key) {
  if (
    typeof key !== 'string' ||
    key === '' ||
    !isWellFormedUtf8String(key) ||
    CONTROL_OR_C1_RE.test(key)
  ) {
    throw new TypeError('Paymos query parameter key must be a non-empty UTF-8 string without control characters.');
  }
}

/**
 * Builds a canonical Paymos query string using RFC 3986 encode-before-sort semantics:
 * 1. RFC 3986 percent-encodes every `(key, value)` pair BEFORE sorting.
 * 2. Sorts encoded pairs lexicographically by ASCII code units (`encodedKey`, then `encodedValue`).
 * 3. Validates every segment via `validateRawQuery` and prepends `?` when non-empty.
 */
export function buildCanonicalQuery(params, options = {}) {
  if (params === undefined || params === null) return '';
  if (typeof params !== 'object') {
    throw new TypeError('Query params must be a plain object, URLSearchParams, or tuple array.');
  }

  const encodedPairs = [];

  if (params instanceof URLSearchParams) {
    for (const [key, value] of params.entries()) {
      validateQueryKey(key);
      const scalar = normalizeQueryScalar(key, value);
      encodedPairs.push([rfc3986Encode(key), rfc3986Encode(scalar)]);
    }
  } else if (Array.isArray(params)) {
    for (let i = 0; i < params.length; i += 1) {
      const entry = params[i];
      if (!Array.isArray(entry) || entry.length !== 2) {
        throw new TypeError('Query param tuple must be a [key, value] pair.');
      }
      validateQueryKey(entry[0]);
      const scalar = normalizeQueryScalar(entry[0], entry[1]);
      encodedPairs.push([rfc3986Encode(entry[0]), rfc3986Encode(scalar)]);
    }
  } else {
    for (const key of Object.keys(params)) {
      const raw = params[key];
      if (raw === undefined || raw === null) continue;
      validateQueryKey(key);
      const encKey = rfc3986Encode(key);
      if (Array.isArray(raw)) {
        if (raw.length === 0) {
          throw new TypeError(`Paymos query filter array cannot be empty for '${key}'.`);
        }
        for (let i = 0; i < raw.length; i += 1) {
          const scalar = normalizeQueryScalar(key, raw[i]);
          encodedPairs.push([encKey, rfc3986Encode(scalar)]);
        }
      } else {
        const scalar = normalizeQueryScalar(key, raw);
        encodedPairs.push([encKey, rfc3986Encode(scalar)]);
      }
    }
  }

  if (encodedPairs.length === 0) return '';

  encodedPairs.sort((a, b) => compareAscii(a[0], b[0]) || compareAscii(a[1], b[1]));
  const query = `?${encodedPairs.map(([k, v]) => `${k}=${v}`).join('&')}`;
  return validateRawQuery(query, options);
}

/**
 * Computes lowercase hex SHA-256 over exact UTF-8 string or raw bytes.
 */
export function sha256Hex(input) {
  if (typeof input === 'string') {
    if (!isWellFormedUtf8String(input)) {
      throw new TypeError('SHA-256 string input contains unpaired surrogate code units.');
    }
    return crypto.createHash('sha256').update(input, 'utf8').digest('hex');
  }
  if (input instanceof Uint8Array) {
    return crypto.createHash('sha256').update(input).digest('hex');
  }
  throw new TypeError('SHA-256 input must be a string or Uint8Array.');
}

/**
 * Computes canonical Paymos request body hash.
 * Empty bodies MUST return `""` (never `sha256("") = e3b0c442...`).
 */
export function computeBodyHash(body) {
  if (body === undefined || body === null) return '';
  if (typeof body === 'string') {
    if (!isWellFormedUtf8String(body)) {
      throw new TypeError('Request body contains invalid UTF-8 (unpaired surrogate code units).');
    }
    return body.length === 0 ? '' : sha256Hex(body);
  }
  if (body instanceof Uint8Array) {
    return body.byteLength === 0 ? '' : sha256Hex(body);
  }
  throw new TypeError('Request body must be a string, Uint8Array, null, or undefined.');
}

function normalizeSigningTimestamp(timestamp) {
  const resolved = timestamp === undefined ? Math.floor(Date.now() / 1000) : timestamp;
  if (typeof resolved === 'number') {
    if (!Number.isSafeInteger(resolved) || resolved < 1 || resolved > MAX_UNIX_TIMESTAMP) {
      throw new TypeError(
        `Request timestamp must be a positive Unix timestamp between 1 and ${MAX_UNIX_TIMESTAMP}.`,
      );
    }
    return String(resolved);
  }
  if (typeof resolved !== 'string' || !POSITIVE_UNIX_TS_RE.test(resolved)) {
    throw new TypeError(
      'Request timestamp must be a positive integer Unix timestamp string without leading zeros.',
    );
  }
  return resolved;
}

/**
 * Signs a Paymos Merchant API v1 request using canonical HMAC-SHA256:
 * - `Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}`
 * - `X-Request-Timestamp: {unix_seconds}`
 * - Canonical string: `{timestamp}\n{UPPER_METHOD}\n{path}\n{query}\n{body_hash}`
 * - Empty body produces `""` (never `sha256("")`).
 */
export function signRequest(input) {
  if (!input || typeof input !== 'object') {
    throw new TypeError('signRequest input object is required.');
  }
  if (
    typeof input.apiKey !== 'string' ||
    input.apiKey.length === 0 ||
    NON_PRINTABLE_ASCII_RE.test(input.apiKey) ||
    CONTROL_OR_C1_RE.test(input.apiKey) ||
    input.apiKey.includes(':') ||
    FORBIDDEN_API_KEY_PREFIX_RE.test(input.apiKey)
  ) {
    throw new TypeError(
      "apiKey must be a non-empty printable ASCII Paymos key without whitespace, control chars, or ':'.",
    );
  }
  if (
    typeof input.apiSecret !== 'string' ||
    input.apiSecret.trim() === '' ||
    !isWellFormedUtf8String(input.apiSecret) ||
    CONTROL_OR_C1_RE.test(input.apiSecret) ||
    FORBIDDEN_SECRET_PREFIX_RE.test(input.apiSecret)
  ) {
    throw new TypeError('apiSecret must be a valid non-empty Paymos signing secret.');
  }
  if (typeof input.method !== 'string' || !HTTP_METHOD_RE.test(input.method)) {
    throw new TypeError('HTTP method must be a non-empty ASCII alphabetic token.');
  }

  const secretOpts = { apiSecret: input.apiSecret };
  const safePath = validateApiPath(input.path, secretOpts);
  const timestamp = normalizeSigningTimestamp(input.timestamp);
  const upperMethod = input.method.toUpperCase();
  const query =
    input.query === undefined || input.query === null || input.query === ''
      ? ''
      : typeof input.query === 'string'
        ? validateRawQuery(input.query, secretOpts)
        : buildCanonicalQuery(input.query, secretOpts);

  const bodyHash = computeBodyHash(input.body);
  const stringToSign = `${timestamp}\n${upperMethod}\n${safePath}\n${query}\n${bodyHash}`;
  const signature = crypto
    .createHmac('sha256', input.apiSecret)
    .update(stringToSign, 'utf8')
    .digest('base64');
  const authorization = `${PAYMOS_AUTH_SCHEME} ${input.apiKey}:${signature}`;

  return {
    timestamp,
    method: upperMethod,
    path: safePath,
    query,
    bodyHash,
    stringToSign,
    signature,
    authorization,
    headers: {
      Authorization: authorization,
      [PAYMOS_TIMESTAMP_HEADER]: timestamp,
    },
  };
}
