import crypto from 'crypto';
import { PAYMOS_WEBHOOK_SIGNATURE_HEADER, isPaymosWebhookEvent } from './catalog.js';
import {
  DEFAULT_MAX_JSON_DEPTH,
  JsonNestingDepthError,
  UnsafeJsonKeyError,
  isWellFormedUtf8String,
  safeJsonParse,
  toAsciiLowerCase,
} from './security.js';

export const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
export const MIN_WEBHOOK_TOLERANCE_SECONDS = 1;
export const MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400;
export const DEFAULT_WEBHOOK_MAX_BODY_BYTES = 1_048_576; // 1 MiB
export const MAX_WEBHOOK_HEADER_BYTES = 4_096;
export const MAX_WEBHOOK_SIGNATURES = 16;
export const MAX_ROTATION_SECRETS = 8;
export const MAX_UNIX_TIMESTAMP = 999_999_999_999;

const POSITIVE_UNIX_TS_RE = /^[1-9]\d{0,11}$/;
const HEX_64_LOWER_RE = /^[0-9a-f]{64}$/;
const CONTROL_OR_C1_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
const NON_PRINTABLE_HEADER_RE = /[^\x20-\x7e]/;
const CANONICAL_SIGNATURE_HEADER_LOWER = 'x-webhook-signature';

const fatalUtf8Decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function isValidSecretString(value) {
  return (
    typeof value === 'string' &&
    value.trim() !== '' &&
    isWellFormedUtf8String(value) &&
    !CONTROL_OR_C1_RE.test(value)
  );
}

function collectCandidateSecrets(secret, previousSecret) {
  const entries = [];
  const seen = new Set();

  if (typeof secret === 'string') {
    if (!isValidSecretString(secret)) return null;
    seen.add(secret);
    entries.push({ value: secret, label: 'primary' });
  } else if (Array.isArray(secret)) {
    if (secret.length === 0 || secret.length > MAX_ROTATION_SECRETS) return null;
    for (let i = 0; i < secret.length; i += 1) {
      const item = secret[i];
      if (!isValidSecretString(item)) return null;
      if (!seen.has(item)) {
        seen.add(item);
        entries.push({ value: item, label: i === 0 ? 'primary' : 'previous' });
      }
    }
  } else {
    return null;
  }

  if (previousSecret !== undefined && previousSecret !== null && previousSecret !== '') {
    if (!isValidSecretString(previousSecret)) return null;
    if (!seen.has(previousSecret)) {
      if (entries.length >= MAX_ROTATION_SECRETS) return null;
      seen.add(previousSecret);
      entries.push({ value: previousSecret, label: 'previous' });
    }
  }

  return entries.length > 0 ? entries : null;
}

/**
 * Extracts ONLY the canonical `X-Webhook-Signature` header (case-insensitive) from
 * a Node/Meteor headers map or Fetch `Headers` instance. Rejects duplicate headers
 * and never accepts any non-canonical alias header.
 */
export function extractWebhookSignatureHeader(headers) {
  if (headers === undefined || headers === null) {
    return { ok: false, reason: 'missing_signature' };
  }
  if (typeof Headers === 'function' && headers instanceof Headers) {
    const val = headers.get(PAYMOS_WEBHOOK_SIGNATURE_HEADER);
    if (val === null || val.trim() === '') {
      return { ok: false, reason: 'missing_signature' };
    }
    return { ok: true, value: val };
  }
  if (typeof headers !== 'object' || Array.isArray(headers)) {
    return { ok: false, reason: 'malformed_header' };
  }

  let matchCount = 0;
  let foundValue;
  for (const key of Object.keys(headers)) {
    if (toAsciiLowerCase(key) === CANONICAL_SIGNATURE_HEADER_LOWER) {
      matchCount += 1;
      if (matchCount > 1) {
        return { ok: false, reason: 'malformed_header' };
      }
      foundValue = headers[key];
    }
  }

  if (matchCount === 0 || foundValue === undefined) {
    return { ok: false, reason: 'missing_signature' };
  }
  if (Array.isArray(foundValue)) {
    if (foundValue.length === 0) return { ok: false, reason: 'missing_signature' };
    if (foundValue.length > 1) return { ok: false, reason: 'malformed_header' };
    const single = foundValue[0];
    if (typeof single !== 'string' || single.trim() === '') {
      return { ok: false, reason: 'missing_signature' };
    }
    return { ok: true, value: single };
  }
  if (typeof foundValue !== 'string' || foundValue.trim() === '') {
    return { ok: false, reason: 'missing_signature' };
  }
  return { ok: true, value: foundValue };
}

/**
 * Strictly parses a Paymos `X-Webhook-Signature` header (`t=<unix>,v1=<64-lower-hex>[,v1=...]`).
 * Fails closed on:
 * - empty or `> 4096`-byte headers
 * - control chars (C0/DEL/C1/U+2028-U+2029), non-printable ASCII, or unpaired surrogates
 * - whitespace around `,` or `=` or inside keys/values
 * - missing `t=`, duplicate `t=`, leading-zero `t=`, or `t <= 0`
 * - uppercase or non-64-char hex `v1=`
 * - unknown keys, missing `v1=`, or `> 16` `v1=` entries
 */
export function parseWebhookHeader(header) {
  if (
    typeof header !== 'string' ||
    header.length === 0 ||
    header.length > MAX_WEBHOOK_HEADER_BYTES ||
    !isWellFormedUtf8String(header) ||
    Buffer.byteLength(header, 'utf8') > MAX_WEBHOOK_HEADER_BYTES ||
    CONTROL_OR_C1_RE.test(header) ||
    NON_PRINTABLE_HEADER_RE.test(header) ||
    header.trim() === ''
  ) {
    return null;
  }

  let timestamp;
  let timestampCount = 0;
  const signatures = [];

  for (const rawPart of header.split(',')) {
    if (rawPart.length === 0 || rawPart !== rawPart.trim()) {
      return null;
    }
    const eqIndex = rawPart.indexOf('=');
    if (eqIndex < 1) {
      return null;
    }
    const key = rawPart.slice(0, eqIndex);
    const value = rawPart.slice(eqIndex + 1);
    if (key === '' || value === '' || value.includes('=') || /\s/.test(key) || /\s/.test(value)) {
      return null;
    }

    if (key === 't') {
      timestampCount += 1;
      if (timestampCount > 1 || !POSITIVE_UNIX_TS_RE.test(value)) {
        return null;
      }
      const parsedTs = Number(value);
      if (!Number.isSafeInteger(parsedTs) || parsedTs < 1 || parsedTs > MAX_UNIX_TIMESTAMP) {
        return null;
      }
      timestamp = parsedTs;
    } else if (key === 'v1') {
      if (!HEX_64_LOWER_RE.test(value) || signatures.length >= MAX_WEBHOOK_SIGNATURES) {
        return null;
      }
      signatures.push(value);
    } else {
      return null;
    }
  }

  if (timestamp === undefined || timestampCount !== 1 || signatures.length === 0) {
    return null;
  }

  return { timestamp, signatures };
}

export const parseWebhookSignatureHeader = parseWebhookHeader;

/**
 * Computes a lowercase 64-hex HMAC-SHA256 webhook signature over `{timestamp}.{rawBody}`.
 */
export function signWebhookPayload(secret, timestamp, rawBody) {
  if (!isValidSecretString(secret)) {
    throw new TypeError('Webhook secret must be a valid non-empty UTF-8 string without control characters.');
  }
  if (!Number.isSafeInteger(timestamp) || timestamp < 1 || timestamp > MAX_UNIX_TIMESTAMP) {
    throw new TypeError('Webhook timestamp must be a positive integer Unix timestamp.');
  }
  if (typeof rawBody !== 'string' && !(rawBody instanceof Uint8Array)) {
    throw new TypeError('Webhook rawBody must be a string or Uint8Array.');
  }
  if (typeof rawBody === 'string') {
    if (!isWellFormedUtf8String(rawBody)) {
      throw new TypeError('Webhook rawBody contains invalid UTF-8 (unpaired surrogate code units).');
    }
    if (
      rawBody.length > DEFAULT_WEBHOOK_MAX_BODY_BYTES ||
      Buffer.byteLength(rawBody, 'utf8') > DEFAULT_WEBHOOK_MAX_BODY_BYTES
    ) {
      throw new RangeError(`Webhook payload exceeds maximum size (${DEFAULT_WEBHOOK_MAX_BODY_BYTES} bytes).`);
    }
  } else {
    if (rawBody.byteLength > DEFAULT_WEBHOOK_MAX_BODY_BYTES) {
      throw new RangeError(`Webhook payload exceeds maximum size (${DEFAULT_WEBHOOK_MAX_BODY_BYTES} bytes).`);
    }
    try {
      fatalUtf8Decoder.decode(rawBody);
    } catch {
      throw new TypeError('Webhook rawBody bytes are not valid UTF-8.');
    }
  }

  const bodyBuf =
    typeof rawBody === 'string'
      ? Buffer.from(rawBody, 'utf8')
      : Buffer.from(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength);
  if (bodyBuf.byteLength > DEFAULT_WEBHOOK_MAX_BODY_BYTES) {
    throw new RangeError(`Webhook payload exceeds maximum size (${DEFAULT_WEBHOOK_MAX_BODY_BYTES} bytes).`);
  }

  return crypto
    .createHmac('sha256', secret)
    .update(`${timestamp}.`, 'utf8')
    .update(bodyBuf)
    .digest('hex');
}

/**
 * Builds a canonical `X-Webhook-Signature` header (`t=<unix>,v1=<hex>[,v1=<hex>]`).
 */
export function buildWebhookSignatureHeader({ secret, previousSecret, timestamp, rawBody }) {
  const primary = signWebhookPayload(secret, timestamp, rawBody);
  const parts = [`t=${timestamp}`, `v1=${primary}`];
  if (typeof previousSecret === 'string' && previousSecret.trim() !== '') {
    const secondary = signWebhookPayload(previousSecret, timestamp, rawBody);
    parts.push(`v1=${secondary}`);
  }
  return parts.join(',');
}

/**
 * Fail-closed, constant-time `X-Webhook-Signature` verifier.
 *
 * - Evaluates EVERY `(secret, v1)` pair across `secret` and optional `previousSecret`
 *   using `crypto.timingSafeEqual` with ZERO early exit.
 * - Enforces `now > 0`, `0 < tolerance <= 86400`, no leading zeros or duplicate `t=`,
 *   max 16 `v1=`, max 4096-byte header, and max 1 MiB body (length pre-check BEFORE `Buffer.from`).
 * - Rejects control chars, invalid UTF-8 bytes, and unpaired surrogates.
 * - Accepts ONLY `X-Webhook-Signature` (never non-canonical alias headers).
 */
export function verifyWebhookSignature(input) {
  if (!input || typeof input !== 'object') {
    return {
      valid: false,
      reason: 'invalid_body',
      message: 'Verification input object is required.',
    };
  }

  const { rawBody } = input;
  if (typeof rawBody !== 'string' && !(rawBody instanceof Uint8Array)) {
    return {
      valid: false,
      reason: 'invalid_body',
      message: 'Webhook rawBody must be a string or Uint8Array.',
    };
  }

  const maxBodyBytes =
    input.maxBodyBytes === undefined ? DEFAULT_WEBHOOK_MAX_BODY_BYTES : input.maxBodyBytes;
  if (
    typeof maxBodyBytes !== 'number' ||
    !Number.isSafeInteger(maxBodyBytes) ||
    maxBodyBytes < 1 ||
    maxBodyBytes > DEFAULT_WEBHOOK_MAX_BODY_BYTES
  ) {
    return {
      valid: false,
      reason: 'invalid_body',
      message: `maxBodyBytes must be an integer between 1 and ${DEFAULT_WEBHOOK_MAX_BODY_BYTES}.`,
    };
  }

  // Length pre-check BEFORE Buffer.from (every UTF-16 code unit encodes to >= 1 UTF-8 byte).
  if (
    (typeof rawBody === 'string' && rawBody.length > maxBodyBytes) ||
    (rawBody instanceof Uint8Array && rawBody.byteLength > maxBodyBytes)
  ) {
    return {
      valid: false,
      reason: 'payload_too_large',
      message: `Webhook payload exceeds maximum allowed size (${maxBodyBytes} bytes).`,
    };
  }

  if (typeof rawBody === 'string') {
    if (!isWellFormedUtf8String(rawBody)) {
      return {
        valid: false,
        reason: 'invalid_utf8',
        message: 'Webhook rawBody contains unpaired surrogate code units.',
      };
    }
    if (Buffer.byteLength(rawBody, 'utf8') > maxBodyBytes) {
      return {
        valid: false,
        reason: 'payload_too_large',
        message: `Webhook payload exceeds maximum allowed size (${maxBodyBytes} bytes).`,
      };
    }
  } else {
    try {
      fatalUtf8Decoder.decode(rawBody);
    } catch {
      return {
        valid: false,
        reason: 'invalid_utf8',
        message: 'Webhook rawBody is not valid UTF-8.',
      };
    }
  }

  const rawBodyBuf =
    typeof rawBody === 'string'
      ? Buffer.from(rawBody, 'utf8')
      : Buffer.from(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength);

  if (rawBodyBuf.byteLength > maxBodyBytes) {
    return {
      valid: false,
      reason: 'payload_too_large',
      message: `Webhook payload exceeds maximum allowed size (${maxBodyBytes} bytes).`,
    };
  }

  const candidateSecrets = collectCandidateSecrets(input.secret, input.previousSecret);
  if (!candidateSecrets) {
    return {
      valid: false,
      reason: 'empty_secret',
      message: 'A valid non-empty webhook signing secret is required.',
    };
  }

  const toleranceSeconds =
    input.toleranceSeconds === undefined
      ? DEFAULT_WEBHOOK_TOLERANCE_SECONDS
      : input.toleranceSeconds;
  if (
    typeof toleranceSeconds !== 'number' ||
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    return {
      valid: false,
      reason: 'invalid_tolerance',
      message: `Replay tolerance must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS} seconds.`,
    };
  }

  const nowSeconds =
    input.nowSeconds === undefined ? Math.floor(Date.now() / 1000) : input.nowSeconds;
  if (
    typeof nowSeconds !== 'number' ||
    !Number.isSafeInteger(nowSeconds) ||
    nowSeconds < 1 ||
    nowSeconds > MAX_UNIX_TIMESTAMP
  ) {
    return {
      valid: false,
      reason: 'invalid_timestamp',
      message: 'Reference Unix timestamp must be a positive integer.',
    };
  }

  let headerValue;
  if (input.signatureHeader !== undefined) {
    if (typeof input.signatureHeader !== 'string' || input.signatureHeader.trim() === '') {
      return {
        valid: false,
        reason: 'missing_signature',
        message: `Missing ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
      };
    }
    headerValue = input.signatureHeader;
  } else {
    const extracted = extractWebhookSignatureHeader(input.headers);
    if (!extracted.ok) {
      return {
        valid: false,
        reason: extracted.reason,
        message: `Invalid or missing ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
      };
    }
    headerValue = extracted.value;
  }

  const parsed = parseWebhookHeader(headerValue);
  if (!parsed) {
    return {
      valid: false,
      reason: 'malformed_header',
      message: `Malformed ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    };
  }

  const skewSeconds = Math.abs(nowSeconds - parsed.timestamp);
  if (skewSeconds > toleranceSeconds) {
    return {
      valid: false,
      reason: 'timestamp_skew',
      message: `Webhook timestamp skew (${skewSeconds}s) exceeds tolerance (${toleranceSeconds}s).`,
      timestamp: parsed.timestamp,
      skewSeconds,
    };
  }

  const prefixBuf = Buffer.from(`${parsed.timestamp}.`, 'utf8');
  const candidateBuffers = parsed.signatures.map((sig) => Buffer.from(sig, 'hex'));

  let matchedIndex = -1;
  let matchedSecretIndex = -1;
  let matchedSecret = null;
  let evaluatedPairs = 0;

  // Constant-time evaluation over ALL (secret, v1) pairs with ZERO early exit.
  for (let sIdx = 0; sIdx < candidateSecrets.length; sIdx += 1) {
    const expectedBuf = crypto
      .createHmac('sha256', candidateSecrets[sIdx].value)
      .update(prefixBuf)
      .update(rawBodyBuf)
      .digest();

    for (let sigIdx = 0; sigIdx < candidateBuffers.length; sigIdx += 1) {
      evaluatedPairs += 1;
      const candBuf = candidateBuffers[sigIdx];
      const isMatch =
        candBuf.byteLength === expectedBuf.byteLength &&
        crypto.timingSafeEqual(candBuf, expectedBuf);
      if (isMatch && matchedIndex === -1) {
        matchedIndex = sigIdx;
        matchedSecretIndex = sIdx;
        matchedSecret = candidateSecrets[sIdx].label;
      }
    }
  }

  if (matchedIndex !== -1) {
    return {
      valid: true,
      timestamp: parsed.timestamp,
      matchedIndex,
      matchedSecretIndex,
      matchedSecret,
      signatureCount: parsed.signatures.length,
      evaluatedPairs,
      skewSeconds,
    };
  }

  return {
    valid: false,
    reason: 'signature_mismatch',
    message: 'Webhook signature did not match payload bytes.',
    timestamp: parsed.timestamp,
    signatureCount: parsed.signatures.length,
    evaluatedPairs,
    skewSeconds,
  };
}

/**
 * Verifies the raw webhook signature FIRST, then safely parses the UTF-8 JSON body
 * (rejecting prototype pollution and depth > 64) and validates the Paymos event envelope.
 */
export function verifyAndParseWebhook(input) {
  const verification = verifyWebhookSignature(input);
  if (!verification.valid) {
    return {
      ok: false,
      stage: 'signature',
      reason: verification.reason,
      message: verification.message,
      verification,
    };
  }

  let jsonText;
  if (typeof input.rawBody === 'string') {
    jsonText = input.rawBody;
  } else {
    try {
      jsonText = fatalUtf8Decoder.decode(input.rawBody);
    } catch {
      return {
        ok: false,
        stage: 'payload',
        reason: 'invalid_utf8',
        message: 'Webhook payload is not valid UTF-8.',
        verification,
      };
    }
  }

  let parsed;
  try {
    parsed = safeJsonParse(jsonText, DEFAULT_MAX_JSON_DEPTH);
  } catch (err) {
    if (err instanceof UnsafeJsonKeyError || err instanceof JsonNestingDepthError) {
      return {
        ok: false,
        stage: 'payload',
        reason: 'unsafe_json_payload',
        message: 'Webhook payload failed JSON safety checks.',
        verification,
      };
    }
    return {
      ok: false,
      stage: 'payload',
      reason: 'invalid_json',
      message: 'Webhook payload is not valid JSON.',
      verification,
    };
  }

  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return {
      ok: false,
      stage: 'payload',
      reason: 'invalid_envelope',
      message: 'Webhook payload root must be a JSON object.',
      verification,
    };
  }

  if (
    typeof parsed.event_id !== 'string' ||
    parsed.event_id.trim() === '' ||
    typeof parsed.event_type !== 'string' ||
    parsed.event_type.trim() === '' ||
    typeof parsed.version !== 'number' ||
    !Number.isSafeInteger(parsed.version) ||
    parsed.version < 1 ||
    typeof parsed.occurred_at !== 'number' ||
    !Number.isSafeInteger(parsed.occurred_at) ||
    parsed.occurred_at <= 0 ||
    parsed.data === null ||
    typeof parsed.data !== 'object' ||
    Array.isArray(parsed.data)
  ) {
    return {
      ok: false,
      stage: 'payload',
      reason: 'invalid_envelope',
      message: 'Webhook payload is missing required envelope fields.',
      verification,
    };
  }

  return {
    ok: true,
    verification,
    knownEventType: isPaymosWebhookEvent(parsed.event_type),
    event: {
      event_id: parsed.event_id,
      event_type: parsed.event_type,
      version: parsed.version,
      occurred_at: parsed.occurred_at,
      data: parsed.data,
    },
  };
}

/**
 * Infers the expected `data.is_test` boolean from an explicit `whsec_live_` / `whsec_test_` prefix.
 * Returns `null` for generic unprefixed `whsec_*` secrets.
 */
export function inferExpectedIsTestFromWebhookSecret(secret) {
  if (typeof secret !== 'string') {
    return null;
  }
  const trimmed = secret.trim();
  if (trimmed.startsWith('whsec_live_')) {
    return false;
  }
  if (trimmed.startsWith('whsec_test_')) {
    return true;
  }
  return null;
}

/**
 * Resolves the exact matched signing secret string from `(secret, previousSecret, matchedSecretIndex)`
 * without mutating `verifyWebhookSignature` / `verifyAndParseWebhook` return shapes.
 */
export function resolveMatchedWebhookSecret(secret, previousSecret, matchedSecretIndex) {
  if (!Number.isSafeInteger(matchedSecretIndex) || matchedSecretIndex < 0) {
    return null;
  }
  const entries = collectCandidateSecrets(secret, previousSecret);
  if (!entries || matchedSecretIndex >= entries.length) {
    return null;
  }
  return entries[matchedSecretIndex].value;
}
