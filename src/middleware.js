import {
  PROBLEM_JSON_HEADERS,
  PaymosConfigurationError,
  createProblemDetails,
  isWellFormedUtf8String,
  toAsciiLowerCase,
} from './security.js';
import {
  DEFAULT_WEBHOOK_MAX_BODY_BYTES,
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  MAX_ROTATION_SECRETS,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  extractWebhookSignatureHeader,
  inferExpectedIsTestFromWebhookSecret,
  resolveMatchedWebhookSecret,
  verifyAndParseWebhook,
} from './webhooks.js';

const DEFAULT_BODY_READ_TIMEOUT_MS = 15_000;
const MAX_BODY_READ_TIMEOUT_MS = 120_000;
const CANONICAL_SIGNATURE_HEADER_LOWER = 'x-webhook-signature';
const CONTROL_OR_C1_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
const HEADER_FIELD_DISALLOWED_RE = /[^\x09\x20-\x7e]/;
const HTTP_OWS_TRIM_RE = /^[ \t]+|[ \t]+$/g;
const STRICT_CONTENT_LENGTH_RE = /^(?:0|[1-9]\d{0,15})$/;

const STATIC_WEBHOOK_PROBLEMS = Object.freeze({
  method_not_allowed: Object.freeze(
    createProblemDetails({
      status: 405,
      code: 'method_not_allowed',
      title: 'Method Not Allowed',
      detail: 'Only HTTP POST requests are accepted for Paymos webhooks.',
    }),
  ),
  unsupported_media_type: Object.freeze(
    createProblemDetails({
      status: 415,
      code: 'unsupported_media_type',
      title: 'Unsupported Media Type',
      detail: 'Webhook requests must use Content-Type: application/json (UTF-8).',
    }),
  ),
  payload_too_large: Object.freeze(
    createProblemDetails({
      status: 413,
      code: 'payload_too_large',
      title: 'Payload Too Large',
      detail: 'Webhook request body exceeds the maximum allowed byte limit.',
    }),
  ),
  request_timeout: Object.freeze(
    createProblemDetails({
      status: 408,
      code: 'request_timeout',
      title: 'Request Timeout',
      detail: 'Timed out while reading the webhook request body.',
    }),
  ),
  invalid_signature: Object.freeze(
    createProblemDetails({
      status: 401,
      code: 'invalid_signature',
      title: 'Unauthorized',
      detail: 'Invalid or missing X-Webhook-Signature header.',
    }),
  ),
  timestamp_skew: Object.freeze(
    createProblemDetails({
      status: 401,
      code: 'timestamp_skew',
      title: 'Unauthorized',
      detail: 'Webhook timestamp is outside the allowed replay tolerance window.',
    }),
  ),
  environment_mismatch: Object.freeze(
    createProblemDetails({
      status: 403,
      code: 'environment_mismatch',
      title: 'Forbidden',
      detail: 'Webhook event environment does not match the signing secret environment.',
    }),
  ),
  invalid_utf8: Object.freeze(
    createProblemDetails({
      status: 400,
      code: 'invalid_utf8',
      title: 'Bad Request',
      detail: 'Webhook body is not valid UTF-8.',
    }),
  ),
  invalid_json: Object.freeze(
    createProblemDetails({
      status: 400,
      code: 'invalid_json',
      title: 'Bad Request',
      detail: 'Webhook body is not valid JSON.',
    }),
  ),
  invalid_payload: Object.freeze(
    createProblemDetails({
      status: 400,
      code: 'invalid_payload',
      title: 'Bad Request',
      detail: 'Webhook request or body is invalid.',
    }),
  ),
  webhook_handler_error: Object.freeze(
    createProblemDetails({
      status: 500,
      code: 'webhook_handler_error',
      title: 'Internal Server Error',
      detail: 'An internal error occurred while processing the webhook event.',
    }),
  ),
});

class PayloadTooLargeError extends Error {
  constructor() {
    super('Webhook payload exceeds maximum allowed size.');
    this.name = 'PayloadTooLargeError';
  }
}

class BodyReadTimeoutError extends Error {
  constructor() {
    super('Webhook body read timed out.');
    this.name = 'BodyReadTimeoutError';
  }
}

class StreamReadError extends Error {
  constructor() {
    super('Failed to read webhook request stream.');
    this.name = 'StreamReadError';
  }
}

function isValidSecretString(value) {
  return (
    typeof value === 'string' &&
    value.trim() !== '' &&
    isWellFormedUtf8String(value) &&
    !CONTROL_OR_C1_RE.test(value)
  );
}

function sendProblemResponse(res, problemKey, extraHeaders, onFinish) {
  if (res.writableEnded || res.headersSent) {
    if (typeof onFinish === 'function') onFinish();
    return;
  }
  const problem =
    Object.prototype.hasOwnProperty.call(STATIC_WEBHOOK_PROBLEMS, problemKey)
      ? STATIC_WEBHOOK_PROBLEMS[problemKey]
      : STATIC_WEBHOOK_PROBLEMS.webhook_handler_error;
  const serialized = JSON.stringify(problem);
  const headers = {
    ...PROBLEM_JSON_HEADERS,
    'Content-Length': String(Buffer.byteLength(serialized, 'utf8')),
    ...(extraHeaders || {}),
  };
  res.writeHead(problem.status, headers);
  res.end(serialized, onFinish);
}

function sendOkJson(res, payload) {
  if (res.writableEnded || res.headersSent) return;
  const serialized = JSON.stringify(payload);
  res.writeHead(200, {
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
    'Content-Length': String(Buffer.byteLength(serialized, 'utf8')),
  });
  res.end(serialized);
}

/**
 * Collects all raw/header values matching a lowercase HTTP header name across
 * `req.rawHeaders` (when present) and `req.headers` (case-insensitively).
 */
function collectHeaderValues(req, targetLower) {
  const fromRaw = [];
  let sawRawHeaders = false;
  if (req && Array.isArray(req.rawHeaders)) {
    sawRawHeaders = true;
    for (let i = 0; i < req.rawHeaders.length; i += 2) {
      const name = req.rawHeaders[i];
      if (typeof name === 'string' && toAsciiLowerCase(name) === targetLower) {
        fromRaw.push(req.rawHeaders[i + 1]);
      }
    }
  }

  const fromMap = [];
  const headers = req && req.headers;
  if (headers && typeof headers === 'object' && !Array.isArray(headers)) {
    for (const key of Object.keys(headers)) {
      if (toAsciiLowerCase(key) === targetLower) {
        const val = headers[key];
        if (Array.isArray(val)) {
          for (let i = 0; i < val.length; i += 1) {
            fromMap.push(val[i]);
          }
        } else if (val !== undefined) {
          fromMap.push(val);
        }
      }
    }
  }

  if (sawRawHeaders) {
    // If both rawHeaders and headers are present, prefer whichever saw more occurrences
    // (or flag conflict when they disagree).
    if (fromRaw.length > 0 && fromMap.length > 0) {
      if (fromRaw.length !== fromMap.length) {
        return [...fromRaw, ...fromMap];
      }
      for (let i = 0; i < fromRaw.length; i += 1) {
        if (fromRaw[i] !== fromMap[i]) {
          return [...fromRaw, ...fromMap];
        }
      }
      return fromRaw;
    }
    return fromRaw.length > 0 ? fromRaw : fromMap;
  }
  return fromMap;
}

/**
 * Strictly validates `Content-Type` header(s):
 * - Rejects missing or duplicate `Content-Type` headers across `rawHeaders` and `headers`.
 * - Accepts ONLY `application/json` (case-insensitive; rejects `application/*+json`).
 * - Optionally accepts ONLY `charset=utf-8` or `charset="utf-8"` (case-insensitive, OWS only).
 */
function isStrictJsonContentType(req) {
  const values = collectHeaderValues(req, 'content-type');
  if (values.length !== 1) return false;
  const raw = values[0];
  if (typeof raw !== 'string' || raw.length === 0 || HEADER_FIELD_DISALLOWED_RE.test(raw)) {
    return false;
  }

  const parts = raw.split(';');
  const mediaType = toAsciiLowerCase(parts[0].replace(HTTP_OWS_TRIM_RE, ''));
  if (mediaType !== 'application/json') {
    return false;
  }

  let sawCharset = false;
  for (let i = 1; i < parts.length; i += 1) {
    const param = parts[i].replace(HTTP_OWS_TRIM_RE, '');
    if (param.length === 0) return false;
    const eqIdx = param.indexOf('=');
    if (eqIdx < 1) return false;
    const name = toAsciiLowerCase(param.slice(0, eqIdx).replace(HTTP_OWS_TRIM_RE, ''));
    let val = param.slice(eqIdx + 1).replace(HTTP_OWS_TRIM_RE, '');
    if (name !== 'charset' || sawCharset) return false;
    sawCharset = true;
    if (val.startsWith('"') && val.endsWith('"') && val.length >= 2) {
      val = val.slice(1, -1);
    }
    if (toAsciiLowerCase(val) !== 'utf-8') {
      return false;
    }
  }

  return true;
}

/**
 * Strictly validates `Content-Length` and `Transfer-Encoding` across `rawHeaders` and `headers`:
 * - Rejects simultaneous `Content-Length` + `Transfer-Encoding` (`400`).
 * - Rejects duplicate, conflicting, array, comma-separated, non-numeric, or leading-zero `Content-Length` (`400`).
 * - Rejects `Content-Length > maxBodyBytes` (`413`).
 */
function validateContentLengthHeaders(req, maxBodyBytes) {
  const clValues = collectHeaderValues(req, 'content-length');
  const teValues = collectHeaderValues(req, 'transfer-encoding');

  if (clValues.length === 0) {
    return { ok: true, declaredLength: null };
  }
  if (teValues.length > 0 || clValues.length > 1) {
    return { ok: false, problemKey: 'invalid_payload' };
  }

  const raw = clValues[0];
  if (typeof raw !== 'string' || raw.length === 0 || HEADER_FIELD_DISALLOWED_RE.test(raw)) {
    return { ok: false, problemKey: 'invalid_payload' };
  }
  const trimmed = raw.replace(HTTP_OWS_TRIM_RE, '');
  if (!STRICT_CONTENT_LENGTH_RE.test(trimmed)) {
    return { ok: false, problemKey: 'invalid_payload' };
  }
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    return { ok: false, problemKey: 'invalid_payload' };
  }
  if (parsed > maxBodyBytes) {
    return { ok: false, problemKey: 'payload_too_large' };
  }
  return { ok: true, declaredLength: parsed };
}

function hasDuplicateRawSignatureHeader(rawHeaders) {
  if (!Array.isArray(rawHeaders)) return false;
  let count = 0;
  for (let i = 0; i < rawHeaders.length; i += 2) {
    const name = rawHeaders[i];
    if (typeof name === 'string' && toAsciiLowerCase(name) === CANONICAL_SIGNATURE_HEADER_LOWER) {
      count += 1;
      if (count > 1) return true;
    }
  }
  return false;
}

function drainQuietly(req) {
  if (!req || req.destroyed || req.readableEnded) return;
  if (typeof req.on === 'function') req.on('error', () => undefined);
  if (typeof req.resume === 'function') req.resume();
}

function destroyQuietly(req) {
  if (!req || req.destroyed) return;
  if (typeof req.on === 'function') req.on('error', () => undefined);
  if (typeof req.destroy === 'function') req.destroy();
}

/**
 * Streaming bounded raw body reader. Accepts Buffer or non-Buffer `Uint8Array` on `req.rawBody`
 * or stream chunks, and fails with `PayloadTooLargeError` BEFORE allocating `> maxBodyBytes`.
 */
function readBoundedRequestBody(req, maxBodyBytes, bodyReadTimeoutMs) {
  if (req.rawBody instanceof Uint8Array) {
    if (req.rawBody.byteLength > maxBodyBytes) {
      return Promise.reject(new PayloadTooLargeError());
    }
    const buf = Buffer.isBuffer(req.rawBody)
      ? req.rawBody
      : Buffer.from(req.rawBody.buffer, req.rawBody.byteOffset, req.rawBody.byteLength);
    return Promise.resolve(buf);
  }

  if (req.destroyed || req.aborted || req.readableEnded) {
    return Promise.reject(new StreamReadError());
  }

  return new Promise((resolve, reject) => {
    const chunks = [];
    let totalBytes = 0;
    let settled = false;

    const cleanup = () => {
      clearTimeout(timeoutId);
      req.removeListener('data', onData);
      req.removeListener('end', onEnd);
      req.removeListener('error', onError);
      req.removeListener('aborted', onAborted);
      req.removeListener('close', onClose);
    };

    const fail = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      req.on('error', () => undefined);
      if (typeof req.pause === 'function') req.pause();
      reject(err);
    };

    const timeoutId = setTimeout(() => {
      fail(new BodyReadTimeoutError());
    }, bodyReadTimeoutMs);

    const onData = (chunk) => {
      if (settled) return;
      const isUint8 = chunk instanceof Uint8Array;
      const chunkByteLen = isUint8
        ? chunk.byteLength
        : Buffer.byteLength(String(chunk), 'utf8');
      if (chunkByteLen === 0) return;
      if (totalBytes + chunkByteLen > maxBodyBytes) {
        fail(new PayloadTooLargeError());
        return;
      }
      const buf = Buffer.isBuffer(chunk)
        ? chunk
        : isUint8
          ? Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength)
          : Buffer.from(String(chunk), 'utf8');
      totalBytes += buf.byteLength;
      chunks.push(buf);
    };

    const onEnd = () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, totalBytes));
    };

    const onError = () => fail(new StreamReadError());
    const onAborted = () => fail(new StreamReadError());
    const onClose = () => {
      if (!settled && !req.readableEnded) {
        fail(new StreamReadError());
      }
    };

    req.on('data', onData);
    req.on('end', onEnd);
    req.on('error', onError);
    req.on('aborted', onAborted);
    req.on('close', onClose);
  });
}

function mapFailureReasonToProblemKey(stage, reason) {
  if (stage === 'signature') {
    if (reason === 'payload_too_large') return 'payload_too_large';
    if (reason === 'timestamp_skew') return 'timestamp_skew';
    if (reason === 'invalid_utf8') return 'invalid_utf8';
    return 'invalid_signature';
  }
  if (reason === 'invalid_utf8') return 'invalid_utf8';
  if (reason === 'invalid_json') return 'invalid_json';
  return 'invalid_payload';
}

/**
 * Creates a Connect-compatible Meteor webhook middleware for:
 * ```js
 * WebApp.connectHandlers.use('/paymos/webhook', createMeteorWebhookMiddleware({
 *   secret: Meteor.settings.private.paymos.webhookSecret,
 *   previousSecret: Meteor.settings.private.paymos.previousWebhookSecret || undefined,
 *   toleranceSeconds: 300,
 *   async onEvent(event, context) { ... },
 * }));
 * ```
 *
 * Security invariants:
 * - Enforces HTTP `POST` (`405`), strict `Content-Type: application/json` with optional UTF-8 charset
 *   (`415`), strict `Content-Length` / `Transfer-Encoding` validation (`400`/`413`), and bounded
 *   streaming 1 MiB body reads (`413` BEFORE allocating `> maxBodyBytes`).
 * - Verifies `X-Webhook-Signature` strictly over exact raw bytes with constant-time `timingSafeEqual`
 *   and `previousSecret` rotation (`401`), rejecting duplicates across `rawHeaders` & mixed-case `headers`.
 * - Rejects invalid UTF-8, invalid JSON, prototype pollution, and malformed envelopes (`400`).
 * - Returns strict RFC 9457 `application/problem+json; charset=utf-8` responses with
 *   `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and ZERO exception leaks (`500`).
 */
export function createMeteorWebhookMiddleware(options) {
  if (!options || typeof options !== 'object' || Array.isArray(options)) {
    throw new PaymosConfigurationError('createMeteorWebhookMiddleware options object is required.');
  }

  const secretOption = options.secret;
  const isResolver = typeof secretOption === 'function';
  const uniqueConfiguredSecrets = new Set();

  if (!isResolver) {
    if (typeof secretOption === 'string') {
      if (!isValidSecretString(secretOption)) {
        throw new PaymosConfigurationError(
          'Webhook secret must be a valid non-empty UTF-8 string without control characters.',
        );
      }
      uniqueConfiguredSecrets.add(secretOption);
    } else if (Array.isArray(secretOption)) {
      if (secretOption.length === 0 || secretOption.length > MAX_ROTATION_SECRETS) {
        throw new PaymosConfigurationError(
          `Webhook secret array must contain between 1 and ${MAX_ROTATION_SECRETS} valid secrets.`,
        );
      }
      for (let i = 0; i < secretOption.length; i += 1) {
        if (!isValidSecretString(secretOption[i])) {
          throw new PaymosConfigurationError(
            'Every webhook secret must be a valid non-empty UTF-8 string without control characters.',
          );
        }
        uniqueConfiguredSecrets.add(secretOption[i]);
      }
    } else {
      throw new PaymosConfigurationError(
        'Webhook secret must be a non-empty string, array of strings, or resolver function.',
      );
    }
  }

  if (options.previousSecret !== undefined && options.previousSecret !== null) {
    if (!isValidSecretString(options.previousSecret)) {
      throw new PaymosConfigurationError(
        'previousSecret must be a valid non-empty UTF-8 string without control characters when provided.',
      );
    }
    if (!isResolver) {
      uniqueConfiguredSecrets.add(options.previousSecret);
      if (uniqueConfiguredSecrets.size > MAX_ROTATION_SECRETS) {
        throw new PaymosConfigurationError(
          `Combined webhook secrets exceed maximum rotation limit (${MAX_ROTATION_SECRETS}).`,
        );
      }
    }
  }

  const toleranceSeconds =
    options.toleranceSeconds === undefined
      ? DEFAULT_WEBHOOK_TOLERANCE_SECONDS
      : options.toleranceSeconds;
  if (
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    throw new PaymosConfigurationError(
      `toleranceSeconds must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS}.`,
    );
  }

  const maxBodyBytes =
    options.maxBodyBytes === undefined ? DEFAULT_WEBHOOK_MAX_BODY_BYTES : options.maxBodyBytes;
  if (
    !Number.isSafeInteger(maxBodyBytes) ||
    maxBodyBytes < 1 ||
    maxBodyBytes > DEFAULT_WEBHOOK_MAX_BODY_BYTES
  ) {
    throw new PaymosConfigurationError(
      `maxBodyBytes must be an integer between 1 and ${DEFAULT_WEBHOOK_MAX_BODY_BYTES}.`,
    );
  }

  const bodyReadTimeoutMs =
    options.bodyReadTimeoutMs === undefined
      ? DEFAULT_BODY_READ_TIMEOUT_MS
      : options.bodyReadTimeoutMs;
  if (
    !Number.isSafeInteger(bodyReadTimeoutMs) ||
    bodyReadTimeoutMs < 1 ||
    bodyReadTimeoutMs > MAX_BODY_READ_TIMEOUT_MS
  ) {
    throw new PaymosConfigurationError(
      `bodyReadTimeoutMs must be an integer between 1 and ${MAX_BODY_READ_TIMEOUT_MS}.`,
    );
  }

  if (options.onEvent !== undefined && typeof options.onEvent !== 'function') {
    throw new PaymosConfigurationError('onEvent must be a function when provided.');
  }
  if (options.onError !== undefined && typeof options.onError !== 'function') {
    throw new PaymosConfigurationError('onError must be a function when provided.');
  }

  const requireJsonContentType = options.requireJsonContentType !== false;

  return async function paymosMeteorWebhookMiddleware(req, res) {
    try {
      const method = toAsciiLowerCase(String((req && req.method) || ''));
      if (method !== 'post') {
        drainQuietly(req);
        sendProblemResponse(res, 'method_not_allowed', { Allow: 'POST' });
        return;
      }

      if (requireJsonContentType && !isStrictJsonContentType(req)) {
        drainQuietly(req);
        sendProblemResponse(res, 'unsupported_media_type');
        return;
      }

      const clCheck = validateContentLengthHeaders(req, maxBodyBytes);
      if (!clCheck.ok) {
        if (clCheck.problemKey === 'payload_too_large') {
          sendProblemResponse(res, 'payload_too_large', { Connection: 'close' }, () => {
            destroyQuietly(req);
          });
        } else {
          drainQuietly(req);
          sendProblemResponse(res, 'invalid_payload');
        }
        return;
      }

      if (hasDuplicateRawSignatureHeader(req && req.rawHeaders)) {
        drainQuietly(req);
        sendProblemResponse(res, 'invalid_signature');
        return;
      }

      const extractedSig = extractWebhookSignatureHeader(req && req.headers);
      if (!extractedSig.ok) {
        drainQuietly(req);
        sendProblemResponse(res, 'invalid_signature');
        return;
      }

      let rawBodyBuf;
      try {
        rawBodyBuf = await readBoundedRequestBody(req, maxBodyBytes, bodyReadTimeoutMs);
      } catch (readErr) {
        if (readErr instanceof PayloadTooLargeError) {
          sendProblemResponse(res, 'payload_too_large', { Connection: 'close' }, () => {
            destroyQuietly(req);
          });
          return;
        }
        if (readErr instanceof BodyReadTimeoutError) {
          sendProblemResponse(res, 'request_timeout', { Connection: 'close' }, () => {
            destroyQuietly(req);
          });
          return;
        }
        sendProblemResponse(res, 'invalid_payload');
        return;
      }

      if (clCheck.declaredLength !== null && rawBodyBuf.byteLength !== clCheck.declaredLength) {
        sendProblemResponse(res, 'invalid_payload');
        return;
      }

      let resolvedSecret;
      try {
        resolvedSecret = isResolver ? await secretOption(req) : secretOption;
      } catch (resolveErr) {
        if (options.onError) {
          try {
            options.onError(resolveErr);
          } catch {
            // Ignore observer errors.
          }
        }
        sendProblemResponse(res, 'invalid_signature');
        return;
      }

      const nowSeconds =
        typeof options.nowSeconds === 'function'
          ? options.nowSeconds()
          : options.nowSeconds;

      const outcome = verifyAndParseWebhook({
        secret: resolvedSecret,
        previousSecret: options.previousSecret,
        signatureHeader: extractedSig.value,
        rawBody: rawBodyBuf,
        nowSeconds,
        toleranceSeconds,
        maxBodyBytes,
      });

      if (!outcome.ok) {
        const problemKey = mapFailureReasonToProblemKey(outcome.stage, outcome.reason);
        sendProblemResponse(res, problemKey);
        return;
      }

      const matchedSecretValue = resolveMatchedWebhookSecret(
        resolvedSecret,
        options.previousSecret,
        outcome.verification.matchedSecretIndex,
      );
      const expectedIsTest = inferExpectedIsTestFromWebhookSecret(matchedSecretValue);
      if (expectedIsTest !== null) {
        const eventData = outcome.event.data;
        const hasOwnIsTest =
          eventData !== null &&
          typeof eventData === 'object' &&
          Object.prototype.hasOwnProperty.call(eventData, 'is_test');
        if (
          !hasOwnIsTest ||
          typeof eventData.is_test !== 'boolean' ||
          eventData.is_test !== expectedIsTest
        ) {
          sendProblemResponse(res, 'environment_mismatch');
          return;
        }
      }

      if (options.onEvent) {
        await options.onEvent(outcome.event, {
          req,
          rawBody: rawBodyBuf,
          verification: outcome.verification,
          knownEventType: outcome.knownEventType,
        });
      }

      sendOkJson(res, {
        received: true,
        event_id: outcome.event.event_id,
      });
    } catch (unexpectedErr) {
      if (options.onError) {
        try {
          options.onError(unexpectedErr);
        } catch {
          // Ignore observer errors.
        }
      }
      sendProblemResponse(res, 'webhook_handler_error');
    }
  };
}
