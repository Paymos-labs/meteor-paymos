import http from 'http';
import https from 'https';
import {
  PAYMOS_API_ORIGIN,
  PAYMOS_TIMESTAMP_HEADER,
  PAYMOS_USER_AGENT,
  isPaymosCryptoAsset,
  isPaymosDepositOnlyNetwork,
  isValidDecimalAmount,
  isValidNonNegativeDecimalAmount,
} from './catalog.js';
import {
  PaymosApiError,
  PaymosConfigurationError,
  PaymosError,
  maskKey,
  redactSecrets,
  safeJsonParse,
} from './security.js';
import {
  buildCanonicalQuery,
  encodePathSegment,
  signRequest,
  validateApiPath,
  validateRawQuery,
} from './signing.js';

export const DEFAULT_TIMEOUT_MS = 30_000;
export const MAX_TIMEOUT_MS = 120_000;
export const DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024; // 2 MiB
export const MAX_ALLOWED_RESPONSE_BYTES = 2 * 1024 * 1024; // 2 MiB hard cap
export const DEFAULT_MAX_RETRIES = 2;
export const MAX_RETRIES_LIMIT = 10;
export const DEFAULT_BASE_DELAY_MS = 150;
export const DEFAULT_MAX_RETRY_DELAY_MS = 30_000;
export const MAX_TIMER_DELAY_MS = 2_147_483_647;

const PAYMENT_KEY_RE = /^pk_(test|live)_[\x21-\x39\x3b-\x7e]+$/;
const PAYOUT_KEY_RE = /^rk_(test|live)_[\x21-\x39\x3b-\x7e]+$/;
const PRINTABLE_ASCII_SECRET_RE = /^[\x20-\x7e]+$/;
const FORBIDDEN_SECRET_PREFIX_RE = /^(?:rs|pk|rk|whsec|wgt)_/i;
const SK_PREFIX_RE = /^sk_/i;
const VALID_SK_SECRET_RE = /^sk_(test|live)_[\x21-\x7e]+$/i;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
const PRINTABLE_VISIBLE_ASCII_RE = /^[\x21-\x7e]+$/;
const NON_PRINTABLE_ASCII_RE = /[^\x21-\x7e]/;
const HEADER_FIELD_DISALLOWED_RE = /[^\x09\x20-\x7e]/;
const HTTP_OWS_TRIM_RE = /^[ \t]+|[ \t]+$/g;
const DIGITS_ONLY_RE = /^\d+$/;
// Strict RFC 9110 §5.6.7 IMF-fixdate (e.g. "Wed, 21 Oct 2015 07:28:00 GMT").
const IMF_FIXDATE_RE =
  /^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), (?:0[1-9]|[12]\d|3[01]) (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{4} (?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d GMT$/;
const LOOPBACK_HTTP_RE = /^http:\/\/(127\.0\.0\.1|localhost|\[::1\])(?::(\d{1,5}))?\/?$/;

const FORBIDDEN_REFUND_FIELDS = Object.freeze([
  'amount',
  'currency',
  'network',
  'destination_address',
  'address',
  'parts',
]);
const SIMULATE_INVOICE_STAGES = new Set(['paid', 'overpaid', 'underpay', 'cancel', 'paid_late']);
const SIMULATE_REFUND_STATUSES = new Set(['completed', 'failed', 'cancelled']);
const SIMULATE_DEPOSIT_STAGES = new Set(['confirming', 'reorged', 'confirmed']);

const CUSTOM_INSPECT_SYMBOL = Symbol.for('nodejs.util.inspect.custom');
const responseTextDecoder = new TextDecoder('utf-8');

/** Private per-instance state kept completely off enumerable object properties. */
const clientState = new WeakMap();

class ResponseSizeLimitError extends PaymosError {}

function countUnicodeScalars(value) {
  let count = 0;
  for (const _cp of value) {
    count += 1;
  }
  return count;
}

function validatePortString(rawPort) {
  if (rawPort === undefined) return true;
  if (!/^[1-9]\d{0,4}$/.test(rawPort)) return false;
  const num = Number(rawPort);
  return Number.isInteger(num) && num >= 1 && num <= 65_535;
}

/**
 * Strictly validates and normalizes the Paymos Merchant API base URL.
 *
 * - Default (`allowLoopbackHttp: false`): locked strictly to `https://api.paymos.io`
 *   (rejects explicit `:port`, `@` userinfo, `?query`, `#fragment`, non-root paths,
 *   cleartext `http://`, and every non-Paymos host).
 * - With `allowLoopbackHttp: true`: additionally permits `http://127.0.0.1[:port]`,
 *   `http://localhost[:port]`, or `http://[::1][:port]` strictly for local test servers
 *   (still forbidden for live keys `pk_live_*` / `rk_live_*`).
 */
export function normalizeApiBaseUrl(rawUrl, options = {}) {
  const candidate = rawUrl === undefined || rawUrl === null ? PAYMOS_API_ORIGIN : rawUrl;
  if (
    typeof candidate !== 'string' ||
    candidate.length === 0 ||
    candidate.length > 256 ||
    NON_PRINTABLE_ASCII_RE.test(candidate) ||
    CONTROL_CHAR_RE.test(candidate) ||
    candidate.includes('@') ||
    candidate.includes('?') ||
    candidate.includes('#') ||
    candidate.includes('%') ||
    candidate.includes('\\')
  ) {
    throw new PaymosConfigurationError(
      `API baseUrl must be strictly locked to ${PAYMOS_API_ORIGIN}.`,
    );
  }

  if (candidate === PAYMOS_API_ORIGIN || candidate === `${PAYMOS_API_ORIGIN}/`) {
    return PAYMOS_API_ORIGIN;
  }

  if (options.allowLoopbackHttp === true) {
    const match = LOOPBACK_HTTP_RE.exec(candidate);
    if (match && validatePortString(match[2])) {
      let parsed;
      try {
        parsed = new URL(candidate);
      } catch {
        parsed = null;
      }
      if (
        parsed &&
        parsed.protocol === 'http:' &&
        parsed.username === '' &&
        parsed.password === '' &&
        parsed.pathname === '/' &&
        parsed.search === '' &&
        parsed.hash === ''
      ) {
        return parsed.origin;
      }
    }
  }

  throw new PaymosConfigurationError(
    `API baseUrl must be strictly locked to ${PAYMOS_API_ORIGIN} (explicit loopback http:// is allowed only for tests with allowLoopbackHttp: true).`,
  );
}

/**
 * Strictly parses an RFC 9110 `Retry-After` header (non-negative delta-seconds or IMF-fixdate),
 * validating printable ASCII + HTAB (`0x09`, `0x20..0x7E`) BEFORE stripping HTTP OWS (`[ \t]`),
 * normalizing leading zeros, clamping large integers to `maxDelayMs`, and rejecting non-IMF dates.
 */
export function parseRetryAfterMs(headerValue, nowMs, maxDelayMs = DEFAULT_MAX_RETRY_DELAY_MS) {
  if (
    typeof headerValue !== 'string' ||
    headerValue.length === 0 ||
    headerValue.length > 128 ||
    HEADER_FIELD_DISALLOWED_RE.test(headerValue)
  ) {
    return null;
  }
  const trimmed = headerValue.replace(HTTP_OWS_TRIM_RE, '');
  if (trimmed.length === 0) {
    return null;
  }
  if (DIGITS_ONLY_RE.test(trimmed)) {
    const normalized = trimmed.replace(/^0+(?=\d)/, '');
    if (normalized.length > 9) {
      return maxDelayMs;
    }
    const seconds = Number(normalized);
    if (!Number.isFinite(seconds) || seconds < 0) return null;
    return Math.min(seconds * 1000, maxDelayMs);
  }
  if (!IMF_FIXDATE_RE.test(trimmed)) {
    return null;
  }
  const parsedDate = Date.parse(trimmed);
  if (Number.isNaN(parsedDate) || new Date(parsedDate).toUTCString() !== trimmed) {
    return null;
  }
  const delta = parsedDate - nowMs;
  if (!Number.isFinite(delta) || delta <= 0) return 0;
  return Math.min(delta, maxDelayMs);
}

function validateApiKey(value, expectedRole) {
  if (typeof value !== 'string') {
    throw new PaymosConfigurationError(
      'API key must be a valid Paymos key (pk_test_*, pk_live_*, rk_test_*, or rk_live_*).',
    );
  }
  const paymentMatch = PAYMENT_KEY_RE.exec(value);
  if (paymentMatch) {
    if (expectedRole === 'payout') {
      throw new PaymosConfigurationError(
        'payoutApiKey must be a Paymos Payout key (rk_test_* or rk_live_*), not a Payment key (pk_*).',
      );
    }
    return { apiKey: value, role: 'payment', env: paymentMatch[1] };
  }
  const payoutMatch = PAYOUT_KEY_RE.exec(value);
  if (payoutMatch) {
    if (expectedRole === 'payment') {
      throw new PaymosConfigurationError(
        'Payment key must start with pk_test_ or pk_live_. Use payoutApiKey for rk_* keys.',
      );
    }
    return { apiKey: value, role: 'payout', env: payoutMatch[1] };
  }
  throw new PaymosConfigurationError(
    "API key must start with pk_test_, pk_live_, rk_test_, or rk_live_ containing printable ASCII without whitespace or ':'.",
  );
}

function validateApiSecret(value, fieldName, expectedEnv) {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value !== value.trim() ||
    !PRINTABLE_ASCII_SECRET_RE.test(value) ||
    CONTROL_CHAR_RE.test(value)
  ) {
    throw new PaymosConfigurationError(
      `${fieldName} must be a non-empty printable ASCII string without leading or trailing whitespace.`,
    );
  }
  if (FORBIDDEN_SECRET_PREFIX_RE.test(value)) {
    throw new PaymosConfigurationError(
      `${fieldName} must be a Paymos API secret (sk_test_* or sk_live_*), not an API key or webhook secret.`,
    );
  }
  if (SK_PREFIX_RE.test(value)) {
    const skMatch = VALID_SK_SECRET_RE.exec(value);
    if (!skMatch) {
      throw new PaymosConfigurationError(
        `${fieldName} must start with sk_test_ or sk_live_ followed by printable ASCII characters.`,
      );
    }
    const secretEnv = skMatch[1].toLowerCase();
    if (secretEnv !== expectedEnv) {
      throw new PaymosConfigurationError(
        `${fieldName} environment (${secretEnv}) does not match the paired API key environment (${expectedEnv}).`,
      );
    }
  }
  return value;
}

function backoffMs(baseDelayMs, attempt, maxRetryDelayMs) {
  const computed = baseDelayMs * 2 ** Math.max(0, attempt - 1);
  if (!Number.isFinite(computed) || computed > maxRetryDelayMs) {
    return maxRetryDelayMs;
  }
  return Math.max(0, computed);
}

function createAbortError(signal) {
  const reason = signal && signal.reason;
  if (reason instanceof Error && reason.name === 'AbortError') {
    return reason;
  }
  const error = new Error('The request was aborted.');
  error.name = 'AbortError';
  return error;
}

function createTimeoutError(timeoutMs) {
  const error = new Error(`Request timed out after ${timeoutMs}ms.`);
  error.name = 'TimeoutError';
  return error;
}

function defaultSleep(ms, signal) {
  if (ms <= 0) return Promise.resolve();
  if (signal && signal.aborted) {
    return Promise.reject(createAbortError(signal));
  }
  const boundedMs = Math.min(Math.floor(ms), MAX_TIMER_DELAY_MS);
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(createAbortError(signal));
    };
    const timer = setTimeout(() => {
      if (signal && typeof signal.removeEventListener === 'function') {
        signal.removeEventListener('abort', onAbort);
      }
      resolve();
    }, boundedMs);
    if (signal && typeof signal.addEventListener === 'function') {
      signal.addEventListener('abort', onAbort, { once: true });
    }
  });
}

function createFallbackAbortController() {
  const listeners = new Set();
  const signal = {
    aborted: false,
    reason: undefined,
    addEventListener(type, fn) {
      if (type !== 'abort' || typeof fn !== 'function') return;
      if (signal.aborted) return;
      listeners.add(fn);
    },
    removeEventListener(type, fn) {
      if (type !== 'abort') return;
      listeners.delete(fn);
    },
  };
  return {
    signal,
    abort(reason) {
      if (signal.aborted) return;
      signal.aborted = true;
      signal.reason = reason;
      const snapshot = [...listeners];
      listeners.clear();
      for (let i = 0; i < snapshot.length; i += 1) {
        try {
          snapshot[i]();
        } catch {
          // Ignore listener exceptions during abort propagation.
        }
      }
    },
  };
}

/**
 * Creates a per-attempt abort + timeout controller that works on both modern Node/Meteor 3.x
 * (`AbortController` with `abort(reason)`) and Meteor 2.16 / Node 14 (zero-dep fallback signal).
 * Tracks `timedOut` explicitly rather than relying solely on `signal.reason`.
 */
function createAttemptSignal(timeoutMs, externalSignal) {
  const hasNativeAbort = typeof AbortController === 'function';
  const controller = hasNativeAbort ? new AbortController() : createFallbackAbortController();
  let timedOut = false;

  const triggerAbort = (reason) => {
    controller.abort(reason);
  };

  const timer = setTimeout(() => {
    timedOut = true;
    triggerAbort(createTimeoutError(timeoutMs));
  }, timeoutMs);

  const onExternalAbort = () => {
    clearTimeout(timer);
    triggerAbort((externalSignal && externalSignal.reason) || createAbortError(externalSignal));
  };

  if (externalSignal) {
    if (externalSignal.aborted) {
      onExternalAbort();
    } else if (typeof externalSignal.addEventListener === 'function') {
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }
  }

  return {
    signal: controller.signal,
    isTimedOut: () => timedOut,
    cleanup: () => {
      clearTimeout(timer);
      if (externalSignal && typeof externalSignal.removeEventListener === 'function') {
        externalSignal.removeEventListener('abort', onExternalAbort);
      }
    },
  };
}

async function readBoundedFetchResponse(
  response,
  maxResponseBytes,
  signal,
  isTimedOut,
  timeoutMs,
  secrets,
) {
  if (signal.aborted) {
    if (response.body && typeof response.body.cancel === 'function') {
      await response.body.cancel().catch(() => undefined);
    }
    if (isTimedOut()) throw createTimeoutError(timeoutMs);
    throw signal.reason instanceof Error ? signal.reason : createAbortError(signal);
  }

  const contentLength =
    response.headers && typeof response.headers.get === 'function'
      ? response.headers.get('content-length')
      : null;
  if (contentLength !== null && /^\d+$/.test(contentLength.trim())) {
    if (Number(contentLength.trim()) > maxResponseBytes) {
      if (response.body && typeof response.body.cancel === 'function') {
        await response.body.cancel().catch(() => undefined);
      }
      throw new ResponseSizeLimitError(
        `Paymos API response exceeded maxResponseBytes limit (${maxResponseBytes} bytes).`,
        { secrets },
      );
    }
  }

  if (response.body && typeof response.body.getReader === 'function') {
    const reader = response.body.getReader();
    const chunks = [];
    let totalBytes = 0;

    const onAbort = () => {
      void reader.cancel(signal.reason).catch(() => undefined);
    };
    signal.addEventListener('abort', onAbort, { once: true });

    try {
      while (true) {
        if (signal.aborted) {
          await reader.cancel(signal.reason).catch(() => undefined);
          if (isTimedOut()) throw createTimeoutError(timeoutMs);
          throw signal.reason instanceof Error ? signal.reason : createAbortError(signal);
        }
        const { done, value } = await reader.read();
        if (signal.aborted) {
          await reader.cancel(signal.reason).catch(() => undefined);
          if (isTimedOut()) throw createTimeoutError(timeoutMs);
          throw signal.reason instanceof Error ? signal.reason : createAbortError(signal);
        }
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        if (totalBytes + value.byteLength > maxResponseBytes) {
          await reader.cancel().catch(() => undefined);
          throw new ResponseSizeLimitError(
            `Paymos API response exceeded maxResponseBytes limit (${maxResponseBytes} bytes).`,
            { secrets },
          );
        }
        totalBytes += value.byteLength;
        chunks.push(value);
      }
    } finally {
      signal.removeEventListener('abort', onAbort);
      reader.releaseLock();
    }

    if (totalBytes === 0) return '';
    const combined = new Uint8Array(totalBytes);
    let offset = 0;
    for (let i = 0; i < chunks.length; i += 1) {
      combined.set(chunks[i], offset);
      offset += chunks[i].byteLength;
    }
    return responseTextDecoder.decode(combined);
  }

  const buffer = new Uint8Array(await response.arrayBuffer());
  if (signal.aborted) {
    if (isTimedOut()) throw createTimeoutError(timeoutMs);
    throw signal.reason instanceof Error ? signal.reason : createAbortError(signal);
  }
  if (buffer.byteLength > maxResponseBytes) {
    throw new ResponseSizeLimitError(
      `Paymos API response exceeded maxResponseBytes limit (${maxResponseBytes} bytes).`,
      { secrets },
    );
  }
  return buffer.byteLength === 0 ? '' : responseTextDecoder.decode(buffer);
}

/**
 * Built-in zero-dependency Node `http`/`https` fallback transport for Meteor 2.16 (Node 14)
 * when `globalThis.fetch` is unavailable. Enforces non-redirecting behavior, timeout abort,
 * premature response abort/close cleanup, and bounded streaming body reads (`<= maxResponseBytes`).
 */
export function nodeHttpTransport(url, init, maxResponseBytes, secrets) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(url);
    const mod = parsed.protocol === 'https:' ? https : http;
    const headersObj = {};
    if (init.headers && typeof init.headers.forEach === 'function') {
      init.headers.forEach((v, k) => {
        headersObj[k] = v;
      });
    } else if (init.headers && typeof init.headers === 'object') {
      for (const [k, v] of Object.entries(init.headers)) {
        headersObj[k] = v;
      }
    }

    const bodyBuf = init.body ? Buffer.from(init.body, 'utf8') : null;
    if (bodyBuf && bodyBuf.byteLength > 0) {
      headersObj['content-length'] = String(bodyBuf.byteLength);
    }

    let settled = false;
    let activeRes = null;

    const finishReject = (err) => {
      if (settled) return;
      settled = true;
      if (init.signal && typeof init.signal.removeEventListener === 'function') {
        init.signal.removeEventListener('abort', onAbort);
      }
      reject(err);
    };

    const req = mod.request(
      {
        protocol: parsed.protocol,
        hostname: parsed.hostname,
        port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method: init.method,
        headers: headersObj,
      },
      (res) => {
        activeRes = res;
        res.on('error', () => {
          finishReject(new Error('HTTP response stream failed.'));
          req.destroy();
        });
        const status = res.statusCode || 0;
        const retryAfter =
          typeof res.headers['retry-after'] === 'string' ? res.headers['retry-after'] : null;

        if (status >= 300 && status < 400) {
          finishReject(
            new PaymosError(
              `Paymos API returned an unexpected redirect (HTTP ${status}); redirects are disabled.`,
              { secrets },
            ),
          );
          res.destroy();
          req.destroy();
          return;
        }

        const cl = res.headers['content-length'];
        if (typeof cl === 'string' && /^\d+$/.test(cl.trim()) && Number(cl.trim()) > maxResponseBytes) {
          finishReject(
            new ResponseSizeLimitError(
              `Paymos API response exceeded maxResponseBytes limit (${maxResponseBytes} bytes).`,
              { secrets },
            ),
          );
          res.destroy();
          req.destroy();
          return;
        }

        const chunks = [];
        let totalBytes = 0;

        res.on('data', (chunk) => {
          if (settled) return;
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
          if (totalBytes + buf.byteLength > maxResponseBytes) {
            finishReject(
              new ResponseSizeLimitError(
                `Paymos API response exceeded maxResponseBytes limit (${maxResponseBytes} bytes).`,
                { secrets },
              ),
            );
            res.destroy();
            req.destroy();
            return;
          }
          totalBytes += buf.byteLength;
          chunks.push(buf);
        });

        res.on('end', () => {
          if (settled) return;
          settled = true;
          if (init.signal && typeof init.signal.removeEventListener === 'function') {
            init.signal.removeEventListener('abort', onAbort);
          }
          const text = totalBytes === 0 ? '' : Buffer.concat(chunks, totalBytes).toString('utf8');
          resolve({
            status,
            ok: status >= 200 && status < 300,
            retryAfter,
            text,
            headersReceived: true,
          });
        });

        res.on('aborted', () => {
          req.destroy();
          finishReject(new Error('HTTP response stream was aborted.'));
        });

        res.on('close', () => {
          if (!settled && !res.complete) {
            finishReject(new Error('HTTP response stream closed before completion.'));
            req.destroy();
          }
        });
      },
    );

    req.on('error', () => {
      finishReject(new Error('HTTP network transport error.'));
    });

    const onAbort = () => {
      finishReject((init.signal && init.signal.reason) || createAbortError(init.signal));
      if (activeRes && !activeRes.destroyed) activeRes.destroy();
      req.destroy();
    };

    if (init.signal) {
      if (init.signal.aborted) {
        onAbort();
        return;
      }
      if (typeof init.signal.addEventListener === 'function') {
        init.signal.addEventListener('abort', onAbort, { once: true });
      }
    }

    if (bodyBuf && bodyBuf.byteLength > 0) {
      req.write(bodyBuf);
    }
    req.end();
  });
}

function requireNonEmptyField(value, fieldName) {
  if (typeof value !== 'string' || value.trim() === '') {
    throw new PaymosConfigurationError(`${fieldName} must be a non-empty string.`);
  }
  return value.trim();
}

function validateReason(reason) {
  if (
    typeof reason !== 'string' ||
    reason.trim().length === 0 ||
    countUnicodeScalars(reason) > 500
  ) {
    throw new PaymosConfigurationError(
      'Cancellation reason must be a non-empty string of 1 to 500 characters.',
    );
  }
  return reason.trim();
}

function normalizeStatusList(status) {
  if (status === undefined || status === null) return undefined;
  if (Array.isArray(status)) {
    const cleaned = status.filter((s) => typeof s === 'string' && s.trim() !== '');
    return cleaned.length > 0 ? cleaned : undefined;
  }
  if (typeof status === 'string' && status.trim() !== '') {
    return [status.trim()];
  }
  return undefined;
}

function normalizeInvoiceProduct(product) {
  if (product === null || typeof product !== 'object' || Array.isArray(product)) {
    throw new PaymosConfigurationError('Each invoice product item must be an object.');
  }
  if (typeof product.title !== 'string' || product.title.trim() === '') {
    throw new PaymosConfigurationError('Invoice product title must be a non-empty string.');
  }
  if (!Number.isSafeInteger(product.quantity) || product.quantity < 1) {
    throw new PaymosConfigurationError('Invoice product quantity must be a positive integer.');
  }
  if (
    typeof product.unit_amount !== 'string' ||
    !isValidNonNegativeDecimalAmount(product.unit_amount)
  ) {
    throw new PaymosConfigurationError(
      'Invoice product unit_amount must be a non-negative decimal string without leading zeros.',
    );
  }
  const normalized = {
    title: product.title.trim(),
    quantity: product.quantity,
    unit_amount: product.unit_amount.trim(),
  };
  if (product.description !== undefined && product.description !== null) {
    if (typeof product.description !== 'string') {
      throw new PaymosConfigurationError('Invoice product description must be a string or null.');
    }
    normalized.description = product.description;
  }
  return normalized;
}

/**
 * Zero-dependency Paymos Merchant API v1 client for Meteor server apps (`paymoslabs:paymos`).
 *
 * Security invariants:
 * - Strict origin lock (`https://api.paymos.io` default; explicit `allowLoopbackHttp: true`
 *   permitted only for test keys / tests, never live keys).
 * - `redirect: 'error'` with fail-closed 3xx refusal so signed headers never leave the origin.
 * - Bounded response body reads (`<= 2 MiB`).
 * - Retries strictly on `GET` requests (network errors, HTTP `5xx`, HTTP `429`) with safe
 *   bounded `Retry-After` handling and fresh timestamps on every retry.
 * - Compatible with both Meteor 3.x (Node 20/22) and Meteor 2.16 (Node 14 without `fetch`,
 *   `AbortController`, or `Headers`).
 * - Private `WeakMap` credential storage and zero raw exception or secret leaks.
 */
export class PaymosClient {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options)) {
      throw new PaymosConfigurationError('PaymosClient options object is required.');
    }

    const hasApiKey = options.apiKey !== undefined;
    const hasApiSecret = options.apiSecret !== undefined;
    if (hasApiKey !== hasApiSecret) {
      throw new PaymosConfigurationError('apiKey and apiSecret must be provided together.');
    }

    const hasPayoutKey = options.payoutApiKey !== undefined;
    const hasPayoutSecret = options.payoutApiSecret !== undefined;
    if (hasPayoutKey !== hasPayoutSecret) {
      throw new PaymosConfigurationError(
        'payoutApiKey and payoutApiSecret must be provided together.',
      );
    }

    if (!hasApiKey && !hasPayoutKey && options.allowUnauthenticated !== true) {
      throw new PaymosConfigurationError(
        'Provide apiKey/apiSecret (pk_* or rk_*) and/or payoutApiKey/payoutApiSecret (rk_*).',
      );
    }

    let paymentCreds = null;
    let payoutCreds = null;

    if (hasApiKey) {
      const parsed = validateApiKey(options.apiKey, hasPayoutKey ? 'payment' : 'any');
      const secret = validateApiSecret(options.apiSecret, 'apiSecret', parsed.env);
      if (parsed.role === 'payment') {
        paymentCreds = { apiKey: parsed.apiKey, apiSecret: secret, env: parsed.env };
      } else {
        payoutCreds = { apiKey: parsed.apiKey, apiSecret: secret, env: parsed.env };
      }
    }

    if (hasPayoutKey) {
      const parsed = validateApiKey(options.payoutApiKey, 'payout');
      const secret = validateApiSecret(options.payoutApiSecret, 'payoutApiSecret', parsed.env);
      payoutCreds = { apiKey: parsed.apiKey, apiSecret: secret, env: parsed.env };
    }

    if (paymentCreds && payoutCreds && paymentCreds.env !== payoutCreds.env) {
      throw new PaymosConfigurationError(
        'Payment and Payout API keys must belong to the same environment (both test or both live).',
      );
    }

    const keyEnv =
      (paymentCreds && paymentCreds.env) || (payoutCreds && payoutCreds.env) || null;

    const baseUrl = normalizeApiBaseUrl(options.baseUrl, {
      allowLoopbackHttp: options.allowLoopbackHttp === true,
    });

    if (keyEnv === 'live' && new URL(baseUrl).protocol !== 'https:') {
      throw new PaymosConfigurationError(
        'Live Paymos API keys (pk_live_* / rk_live_*) require an https:// baseUrl.',
      );
    }

    const timeoutMs = options.timeoutMs === undefined ? DEFAULT_TIMEOUT_MS : options.timeoutMs;
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > MAX_TIMEOUT_MS) {
      throw new PaymosConfigurationError(
        `timeoutMs must be an integer between 1 and ${MAX_TIMEOUT_MS}.`,
      );
    }

    const maxResponseBytes =
      options.maxResponseBytes === undefined
        ? DEFAULT_MAX_RESPONSE_BYTES
        : options.maxResponseBytes;
    if (
      !Number.isSafeInteger(maxResponseBytes) ||
      maxResponseBytes < 1 ||
      maxResponseBytes > MAX_ALLOWED_RESPONSE_BYTES
    ) {
      throw new PaymosConfigurationError(
        `maxResponseBytes must be an integer between 1 and ${MAX_ALLOWED_RESPONSE_BYTES}.`,
      );
    }

    const maxRetries =
      options.retry === false
        ? 0
        : options.maxRetries !== undefined
          ? options.maxRetries
          : options.retry && options.retry.maxRetries !== undefined
            ? options.retry.maxRetries
            : DEFAULT_MAX_RETRIES;
    if (!Number.isSafeInteger(maxRetries) || maxRetries < 0 || maxRetries > MAX_RETRIES_LIMIT) {
      throw new PaymosConfigurationError(
        `maxRetries must be an integer between 0 and ${MAX_RETRIES_LIMIT}.`,
      );
    }

    const baseDelayMs =
      options.retry === false
        ? 0
        : options.retry && options.retry.baseDelayMs !== undefined
          ? options.retry.baseDelayMs
          : DEFAULT_BASE_DELAY_MS;
    if (!Number.isSafeInteger(baseDelayMs) || baseDelayMs < 0 || baseDelayMs > MAX_TIMER_DELAY_MS) {
      throw new PaymosConfigurationError(
        `retry.baseDelayMs must be an integer between 0 and ${MAX_TIMER_DELAY_MS}.`,
      );
    }

    const maxRetryDelayMs =
      options.retry === false
        ? 0
        : options.retry && options.retry.maxRetryDelayMs !== undefined
          ? options.retry.maxRetryDelayMs
          : DEFAULT_MAX_RETRY_DELAY_MS;
    if (
      !Number.isSafeInteger(maxRetryDelayMs) ||
      maxRetryDelayMs < 0 ||
      maxRetryDelayMs > MAX_TIMER_DELAY_MS
    ) {
      throw new PaymosConfigurationError(
        `retry.maxRetryDelayMs must be an integer between 0 and ${MAX_TIMER_DELAY_MS}.`,
      );
    }

    const userAgent = options.userAgent === undefined ? PAYMOS_USER_AGENT : options.userAgent;
    if (typeof userAgent !== 'string' || userAgent.trim() === '' || CONTROL_CHAR_RE.test(userAgent)) {
      throw new PaymosConfigurationError(
        'userAgent must be a non-empty string without control characters.',
      );
    }

    const fetchImpl =
      options.fetch !== undefined
        ? options.fetch
        : typeof globalThis.fetch === 'function'
          ? globalThis.fetch.bind(globalThis)
          : null;
    if (options.fetch !== undefined && typeof options.fetch !== 'function') {
      throw new PaymosConfigurationError('Custom fetch option must be a function.');
    }

    this.baseUrl = baseUrl;
    Object.defineProperty(this, 'baseUrl', {
      value: baseUrl,
      writable: false,
      enumerable: true,
      configurable: false,
    });

    clientState.set(this, {
      paymentCreds,
      payoutCreds,
      keyEnv,
      timeoutMs,
      maxResponseBytes,
      maxRetries,
      baseDelayMs,
      maxRetryDelayMs,
      userAgent,
      fetchImpl,
      clock: typeof options.clock === 'function' ? options.clock : () => Date.now(),
      sleep: typeof options.sleep === 'function' ? options.sleep : defaultSleep,
    });
  }

  get hasPaymentCredentials() {
    return clientState.get(this).paymentCreds !== null;
  }

  get hasPayoutCredentials() {
    return clientState.get(this).payoutCreds !== null;
  }

  get keyEnvironment() {
    return clientState.get(this).keyEnv;
  }

  toJSON() {
    const s = clientState.get(this);
    return {
      name: 'PaymosClient',
      baseUrl: this.baseUrl,
      keyEnvironment: s.keyEnv,
      paymentKey: s.paymentCreds ? maskKey(s.paymentCreds.apiKey) : null,
      payoutKey: s.payoutCreds ? maskKey(s.payoutCreds.apiKey) : null,
      timeoutMs: s.timeoutMs,
      maxRetries: s.maxRetries,
      maxResponseBytes: s.maxResponseBytes,
    };
  }

  [CUSTOM_INSPECT_SYMBOL]() {
    return this.toJSON();
  }

  async request(method, path, options = {}) {
    const state = clientState.get(this);

    if (typeof method !== 'string' || !/^[A-Za-z]+$/.test(method)) {
      throw new PaymosConfigurationError('HTTP method must be a non-empty ASCII token.');
    }
    const upperMethod = method.toUpperCase();

    const authenticated = options.authenticated !== false;
    const credentialKind = options.credentialKind || 'any';
    let creds = null;
    if (authenticated) {
      if (credentialKind === 'payment') {
        if (!state.paymentCreds) {
          throw new PaymosConfigurationError(
            'Payment endpoints require a Paymos Payment key (pk_test_* or pk_live_*).',
          );
        }
        creds = state.paymentCreds;
      } else if (credentialKind === 'payout') {
        if (!state.payoutCreds) {
          throw new PaymosConfigurationError(
            'Payout endpoints require a Paymos Payout key (rk_test_* or rk_live_*).',
          );
        }
        creds = state.payoutCreds;
      } else {
        creds = state.paymentCreds || state.payoutCreds;
        if (!creds) {
          throw new PaymosConfigurationError('No Paymos API credentials configured.');
        }
      }
    }

    const secrets = [];
    if (state.paymentCreds) {
      secrets.push(state.paymentCreds.apiSecret, state.paymentCreds.apiKey);
    }
    if (state.payoutCreds) {
      secrets.push(state.payoutCreds.apiSecret, state.payoutCreds.apiKey);
    }

    const activeSecretOpt = creds ? { apiSecret: creds.apiSecret } : {};
    const safePath = validateApiPath(path, activeSecretOpt);
    const query =
      options.query === undefined || options.query === null || options.query === ''
        ? ''
        : typeof options.query === 'string'
          ? validateRawQuery(options.query, activeSecretOpt)
          : buildCanonicalQuery(options.query, activeSecretOpt);

    const serializedBody = options.body === undefined ? '' : JSON.stringify(options.body);
    const bodyText = typeof serializedBody === 'string' ? serializedBody : '';
    const externalSignal = options.signal;
    const url = `${this.baseUrl}${safePath}${query}`;

    let idempotencyKey;
    if (options.idempotencyKey !== undefined) {
      if (
        typeof options.idempotencyKey !== 'string' ||
        options.idempotencyKey.trim() === '' ||
        options.idempotencyKey.length > 256 ||
        !PRINTABLE_VISIBLE_ASCII_RE.test(options.idempotencyKey.trim())
      ) {
        throw new PaymosConfigurationError(
          'idempotencyKey must be a non-empty printable ASCII string up to 256 characters.',
        );
      }
      idempotencyKey = options.idempotencyKey.trim();
    }

    const maxRetries =
      options.maxRetries !== undefined ? options.maxRetries : state.maxRetries;
    if (!Number.isSafeInteger(maxRetries) || maxRetries < 0 || maxRetries > MAX_RETRIES_LIMIT) {
      throw new PaymosConfigurationError(
        `maxRetries must be an integer between 0 and ${MAX_RETRIES_LIMIT}.`,
      );
    }

    // Strict GET-only retry policy.
    const isRetryableMethod = upperMethod === 'GET';
    let attempt = 0;

    while (true) {
      if (externalSignal && externalSignal.aborted) {
        throw createAbortError(externalSignal);
      }

      const headersMap = {
        Accept: 'application/json',
        'User-Agent': state.userAgent,
      };

      if (creds) {
        const timestamp = String(Math.floor(state.clock() / 1000));
        const signed = signRequest({
          apiKey: creds.apiKey,
          apiSecret: creds.apiSecret,
          timestamp,
          method: upperMethod,
          path: safePath,
          query,
          body: bodyText,
        });
        headersMap.Authorization = signed.authorization;
        headersMap[PAYMOS_TIMESTAMP_HEADER] = signed.timestamp;
      }

      if (idempotencyKey !== undefined) {
        headersMap['Idempotency-Key'] = idempotencyKey;
      }

      if (bodyText !== '') {
        headersMap['Content-Type'] = 'application/json';
      }

      const { signal, isTimedOut, cleanup } = createAttemptSignal(state.timeoutMs, externalSignal);
      let retryDelayMs;
      let headersReceived = false;

      try {
        let status;
        let ok;
        let retryAfterHeader = null;
        let responseText = '';

        if (state.fetchImpl) {
          const fetchHeaders =
            typeof Headers === 'function' ? new Headers(headersMap) : headersMap;
          const init = {
            method: upperMethod,
            headers: fetchHeaders,
            signal,
            redirect: 'error',
          };
          if (bodyText !== '') {
            init.body = bodyText;
          }

          const response = await state.fetchImpl(url, init);
          headersReceived = true;

          if (externalSignal && externalSignal.aborted) {
            if (response.body && typeof response.body.cancel === 'function') {
              await response.body.cancel().catch(() => undefined);
            }
            throw createAbortError(externalSignal);
          }

          if (
            response.type === 'opaqueredirect' ||
            response.redirected === true ||
            (response.status >= 300 && response.status < 400)
          ) {
            if (response.body && typeof response.body.cancel === 'function') {
              await response.body.cancel().catch(() => undefined);
            }
            throw new PaymosError(
              `Paymos API returned an unexpected redirect (HTTP ${response.status}); redirects are disabled.`,
              { secrets },
            );
          }

          status = response.status;
          ok = response.ok;
          retryAfterHeader =
            response.headers && typeof response.headers.get === 'function'
              ? response.headers.get('retry-after')
              : null;

          const retryableStatus = status === 429 || (status >= 500 && status <= 599);
          if (isRetryableMethod && retryableStatus && attempt < maxRetries) {
            const retryAfterMs = parseRetryAfterMs(
              retryAfterHeader,
              state.clock(),
              state.maxRetryDelayMs,
            );
            if (response.body && typeof response.body.cancel === 'function') {
              await response.body.cancel().catch(() => undefined);
            }
            attempt += 1;
            retryDelayMs = Math.min(
              Math.max(
                backoffMs(state.baseDelayMs, attempt, state.maxRetryDelayMs),
                retryAfterMs || 0,
              ),
              state.maxRetryDelayMs,
            );
          } else {
            responseText = await readBoundedFetchResponse(
              response,
              state.maxResponseBytes,
              signal,
              isTimedOut,
              state.timeoutMs,
              secrets,
            );
          }
        } else {
          const res = await nodeHttpTransport(
            url,
            {
              method: upperMethod,
              headers: headersMap,
              body: bodyText !== '' ? bodyText : undefined,
              signal,
            },
            state.maxResponseBytes,
            secrets,
          );
          headersReceived = res.headersReceived;
          status = res.status;
          ok = res.ok;
          retryAfterHeader = res.retryAfter;
          responseText = res.text;

          const retryableStatus = status === 429 || (status >= 500 && status <= 599);
          if (isRetryableMethod && retryableStatus && attempt < maxRetries) {
            const retryAfterMs = parseRetryAfterMs(
              retryAfterHeader,
              state.clock(),
              state.maxRetryDelayMs,
            );
            attempt += 1;
            retryDelayMs = Math.min(
              Math.max(
                backoffMs(state.baseDelayMs, attempt, state.maxRetryDelayMs),
                retryAfterMs || 0,
              ),
              state.maxRetryDelayMs,
            );
          }
        }

        if (retryDelayMs === undefined) {
          if (!ok) {
            throw new PaymosApiError(status, responseText, { secrets });
          }
          if (responseText.trim() === '') {
            return {};
          }
          try {
            return safeJsonParse(responseText);
          } catch {
            throw new PaymosError('Paymos API returned invalid JSON.', { secrets });
          }
        }
      } catch (err) {
        if (externalSignal && externalSignal.aborted) {
          throw createAbortError(externalSignal);
        }
        if (err instanceof ResponseSizeLimitError || err instanceof PaymosError) {
          throw err;
        }
        if (headersReceived || attempt >= maxRetries || !isRetryableMethod) {
          const timedOut = isTimedOut() || (err instanceof Error && err.name === 'TimeoutError');
          const safeDetail = timedOut
            ? `Request timed out after ${state.timeoutMs}ms.`
            : redactSecrets(
                err instanceof Error ? err.message : 'Network transport failure.',
                secrets,
              ) || 'Network transport failure.';
          throw new PaymosError(`Paymos request failed: ${safeDetail}`, { secrets });
        }
        attempt += 1;
        retryDelayMs = backoffMs(state.baseDelayMs, attempt, state.maxRetryDelayMs);
      } finally {
        cleanup();
      }

      if (retryDelayMs !== undefined && retryDelayMs > 0) {
        await state.sleep(retryDelayMs, externalSignal);
      }
    }
  }

  // ── System ──

  getTime(options = {}) {
    const s = clientState.get(this);
    const hasAnyCreds = s.paymentCreds !== null || s.payoutCreds !== null;
    return this.request('GET', '/v1/time', {
      authenticated: options.authenticated !== undefined ? options.authenticated : hasAnyCreds,
      credentialKind: 'any',
      signal: options.signal,
      maxRetries: options.maxRetries,
    });
  }

  // ── Invoices (Payment key pk_*) ──

  createInvoice(input, options = {}) {
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
      throw new PaymosConfigurationError('Invoice input object is required.');
    }
    const projectId = requireNonEmptyField(input.project_id, 'project_id');
    const amount = requireNonEmptyField(input.amount, 'amount');
    if (!isValidDecimalAmount(amount)) {
      throw new PaymosConfigurationError(
        "Invoice amount must be a positive decimal string without leading zeros (e.g. '47.00').",
      );
    }
    const currency = requireNonEmptyField(input.currency, 'currency').toUpperCase();
    if (
      typeof input.external_order_id !== 'string' ||
      input.external_order_id.trim().length === 0 ||
      countUnicodeScalars(input.external_order_id) > 128
    ) {
      throw new PaymosConfigurationError(
        'external_order_id must be a non-empty string of 1 to 128 characters.',
      );
    }
    const externalOrderId = input.external_order_id.trim();
    if (externalOrderId.startsWith('wgt_')) {
      throw new PaymosConfigurationError(
        "external_order_id cannot start with 'wgt_' (reserved for Paymos widgets).",
      );
    }

    const payload = {
      project_id: projectId,
      amount,
      currency,
      external_order_id: externalOrderId,
    };

    if (input.network !== undefined && input.network !== null) {
      if (typeof input.network !== 'string') {
        throw new PaymosConfigurationError('network must be a string or null.');
      }
      if (isPaymosCryptoAsset(currency) && input.network.trim() !== '') {
        const net = input.network.trim().toUpperCase();
        if (net === 'TRON') {
          throw new PaymosConfigurationError(
            "Use the canonical Paymos network code 'TRC20' instead of 'TRON'.",
          );
        }
        payload.network = net;
      }
    }

    if (input.customer_fee_percent !== undefined && input.customer_fee_percent !== null) {
      if (
        typeof input.customer_fee_percent !== 'number' ||
        !Number.isFinite(input.customer_fee_percent) ||
        input.customer_fee_percent < 0 ||
        input.customer_fee_percent > 100
      ) {
        throw new PaymosConfigurationError(
          'customer_fee_percent must be a finite number between 0 and 100.',
        );
      }
      payload.customer_fee_percent = input.customer_fee_percent;
    }

    if (typeof input.client_id === 'string' && input.client_id.trim() !== '') {
      payload.client_id = input.client_id.trim();
    }

    if (input.products !== undefined) {
      if (input.products === null) {
        payload.products = null;
      } else if (Array.isArray(input.products)) {
        if (input.products.length < 1 || input.products.length > 50) {
          throw new PaymosConfigurationError(
            'products must contain between 1 and 50 items when provided.',
          );
        }
        payload.products = input.products.map(normalizeInvoiceProduct);
      } else {
        throw new PaymosConfigurationError('products must be an array or null.');
      }
    }

    return this.request('POST', '/v1/invoices', {
      body: payload,
      signal: options.signal,
      idempotencyKey: options.idempotencyKey,
      credentialKind: 'payment',
    });
  }

  /**
   * Lists merchant invoices (`GET /v1/invoices`).
   * Returns `{ items, next_cursor }` preserving all flat `InvoiceListItemContract` wire fields
   * (`invoice_id`, `project_id`, `external_order_id`, `client_id`, `status`, `is_final`,
   * `is_test`, `amount`, `currency`, `network`, `created_at`, `expires_at`, `completed_at`,
   * `paid_late_at`).
   */
  listInvoices(params = {}, options = {}) {
    const query = buildCanonicalQuery({
      project_id:
        typeof params.project_id === 'string' ? params.project_id.trim() || undefined : undefined,
      limit: params.limit,
      cursor: params.cursor,
      status: normalizeStatusList(params.status),
      external_order_id:
        typeof params.external_order_id === 'string'
          ? params.external_order_id.trim() || undefined
          : undefined,
      created_from: params.created_from,
      created_to: params.created_to,
    });
    return this.request('GET', '/v1/invoices', {
      query,
      signal: options.signal,
      credentialKind: 'payment',
      maxRetries: options.maxRetries,
    });
  }

  getInvoice(id, options = {}) {
    const seg = encodePathSegment(id, 'invoice_id');
    return this.request('GET', `/v1/invoices/${seg}`, {
      signal: options.signal,
      credentialKind: 'payment',
      maxRetries: options.maxRetries,
    });
  }

  cancelInvoice(id, reason, options = {}) {
    const seg = encodePathSegment(id, 'invoice_id');
    const validReason = validateReason(reason);
    return this.request('POST', `/v1/invoices/${seg}/cancel`, {
      body: { reason: validReason },
      signal: options.signal,
      idempotencyKey: options.idempotencyKey,
      credentialKind: 'payment',
    });
  }

  confirmInvoicePayment(id, input, options = {}) {
    const seg = encodePathSegment(id, 'invoice_id');
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
      throw new PaymosConfigurationError('Confirm invoice payment input object is required.');
    }
    const currency = requireNonEmptyField(input.currency, 'currency').toUpperCase();
    const network = requireNonEmptyField(input.network, 'network').toUpperCase();
    if (network === 'TRON') {
      throw new PaymosConfigurationError(
        "Use the canonical Paymos network code 'TRC20' instead of 'TRON'.",
      );
    }
    return this.request('POST', `/v1/invoices/${seg}/confirm-payment`, {
      body: { currency, network },
      signal: options.signal,
      idempotencyKey: options.idempotencyKey,
      credentialKind: 'payment',
    });
  }

  simulateInvoicePayment(id, stage, options = {}) {
    const seg = encodePathSegment(id, 'invoice_id');
    if (typeof stage !== 'string' || !SIMULATE_INVOICE_STAGES.has(stage)) {
      throw new PaymosConfigurationError(
        'stage must be one of: paid, overpaid, underpay, cancel, paid_late.',
      );
    }
    return this.request('POST', `/v1/sandbox/invoices/${seg}/simulate-payment`, {
      body: { stage },
      signal: options.signal,
      credentialKind: 'payment',
    });
  }

  // ── Payment Channels & Deposits (Payment key pk_*) ──

  createPaymentChannel(input, options = {}) {
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
      throw new PaymosConfigurationError('Payment channel input object is required.');
    }
    const projectId = requireNonEmptyField(input.project_id, 'project_id');
    const externalId = requireNonEmptyField(input.external_id, 'external_id');
    return this.request('POST', '/v1/payment-channels', {
      body: { project_id: projectId, external_id: externalId },
      signal: options.signal,
      idempotencyKey: options.idempotencyKey,
      credentialKind: 'payment',
    });
  }

  listPaymentChannels(params = {}, options = {}) {
    const query = buildCanonicalQuery({
      project_id:
        typeof params.project_id === 'string' ? params.project_id.trim() || undefined : undefined,
      external_id:
        typeof params.external_id === 'string' ? params.external_id.trim() || undefined : undefined,
      status: normalizeStatusList(params.status),
      limit: params.limit,
      cursor: params.cursor,
    });
    return this.request('GET', '/v1/payment-channels', {
      query,
      signal: options.signal,
      credentialKind: 'payment',
      maxRetries: options.maxRetries,
    });
  }

  getPaymentChannel(id, options = {}) {
    const seg = encodePathSegment(id, 'payment_channel_id');
    return this.request('GET', `/v1/payment-channels/${seg}`, {
      signal: options.signal,
      credentialKind: 'payment',
      maxRetries: options.maxRetries,
    });
  }

  blockPaymentChannel(id, options = {}) {
    const seg = encodePathSegment(id, 'payment_channel_id');
    return this.request('POST', `/v1/payment-channels/${seg}/block`, {
      signal: options.signal,
      credentialKind: 'payment',
    });
  }

  unblockPaymentChannel(id, options = {}) {
    const seg = encodePathSegment(id, 'payment_channel_id');
    return this.request('POST', `/v1/payment-channels/${seg}/unblock`, {
      signal: options.signal,
      credentialKind: 'payment',
    });
  }

  listPaymentChannelDeposits(params = {}, options = {}) {
    const query = buildCanonicalQuery({
      project_id:
        typeof params.project_id === 'string' ? params.project_id.trim() || undefined : undefined,
      payment_channel_id:
        typeof params.payment_channel_id === 'string'
          ? params.payment_channel_id.trim() || undefined
          : undefined,
      confirmed_from: params.confirmed_from,
      limit: params.limit,
      cursor: params.cursor,
    });
    return this.request('GET', '/v1/payment-channel-deposits', {
      query,
      signal: options.signal,
      credentialKind: 'payment',
      maxRetries: options.maxRetries,
    });
  }

  getPaymentChannelDeposit(id, options = {}) {
    const seg = encodePathSegment(id, 'deposit_id');
    return this.request('GET', `/v1/payment-channel-deposits/${seg}`, {
      signal: options.signal,
      credentialKind: 'payment',
      maxRetries: options.maxRetries,
    });
  }

  simulatePaymentChannelDeposit(id, input, options = {}) {
    const seg = encodePathSegment(id, 'payment_channel_id');
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
      throw new PaymosConfigurationError('Simulate deposit input object is required.');
    }
    const amount = requireNonEmptyField(input.amount, 'amount');
    if (!isValidDecimalAmount(amount)) {
      throw new PaymosConfigurationError(
        "Deposit amount must be a positive decimal string without leading zeros (e.g. '10.50').",
      );
    }
    const currency = requireNonEmptyField(input.currency, 'currency').toUpperCase();
    const network = requireNonEmptyField(input.network, 'network').toUpperCase();
    if (network === 'TRON') {
      throw new PaymosConfigurationError(
        "Use the canonical Paymos network code 'TRC20' instead of 'TRON'.",
      );
    }
    const payload = { amount, currency, network };
    if (input.stage !== undefined) {
      if (typeof input.stage !== 'string' || !SIMULATE_DEPOSIT_STAGES.has(input.stage)) {
        throw new PaymosConfigurationError('stage must be one of: confirming, reorged, confirmed.');
      }
      payload.stage = input.stage;
    }
    return this.request('POST', `/v1/sandbox/payment-channels/${seg}/simulate-deposit`, {
      body: payload,
      signal: options.signal,
      credentialKind: 'payment',
    });
  }

  // ── Refunds (Payment key pk_*) ──

  createRefund(input, options = {}) {
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
      throw new PaymosConfigurationError('Refund input object is required.');
    }
    for (let i = 0; i < FORBIDDEN_REFUND_FIELDS.length; i += 1) {
      const forbidden = FORBIDDEN_REFUND_FIELDS[i];
      if (
        Object.prototype.hasOwnProperty.call(input, forbidden) &&
        input[forbidden] !== undefined
      ) {
        throw new PaymosConfigurationError(
          `Refund field '${forbidden}' is rejected; refund amounts and destinations are server-calculated.`,
        );
      }
    }
    const invoiceId = requireNonEmptyField(input.invoice_id, 'invoice_id');
    if (input.mode !== 'full' && input.mode !== 'overpayment') {
      throw new PaymosConfigurationError("Refund mode must be 'full' or 'overpayment'.");
    }
    if (
      typeof input.external_order_id !== 'string' ||
      input.external_order_id.trim().length === 0 ||
      countUnicodeScalars(input.external_order_id) > 200
    ) {
      throw new PaymosConfigurationError(
        'Refund external_order_id must be a non-empty string of 1 to 200 characters.',
      );
    }
    return this.request('POST', '/v1/refunds', {
      body: {
        invoice_id: invoiceId,
        mode: input.mode,
        external_order_id: input.external_order_id.trim(),
      },
      signal: options.signal,
      idempotencyKey: options.idempotencyKey,
      credentialKind: 'payment',
    });
  }

  listRefunds(params = {}, options = {}) {
    const query = buildCanonicalQuery({
      invoice_id:
        typeof params.invoice_id === 'string' ? params.invoice_id.trim() || undefined : undefined,
      status: normalizeStatusList(params.status),
      created_from: params.created_from,
      created_to: params.created_to,
      cursor: params.cursor,
      limit: params.limit,
    });
    return this.request('GET', '/v1/refunds', {
      query,
      signal: options.signal,
      credentialKind: 'payment',
      maxRetries: options.maxRetries,
    });
  }

  getRefund(id, options = {}) {
    const seg = encodePathSegment(id, 'refund_id');
    return this.request('GET', `/v1/refunds/${seg}`, {
      signal: options.signal,
      credentialKind: 'payment',
      maxRetries: options.maxRetries,
    });
  }

  simulateRefund(id, status, options = {}) {
    const seg = encodePathSegment(id, 'refund_id');
    if (typeof status !== 'string' || !SIMULATE_REFUND_STATUSES.has(status)) {
      throw new PaymosConfigurationError('status must be one of: completed, failed, cancelled.');
    }
    return this.request('POST', `/v1/sandbox/refunds/${seg}/simulate`, {
      body: { status },
      signal: options.signal,
      credentialKind: 'payment',
    });
  }

  // ── Withdrawals & Balances (Payout key rk_*) ──

  createWithdrawal(input, options = {}) {
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
      throw new PaymosConfigurationError('Withdrawal input object is required.');
    }
    const destinationAddress = requireNonEmptyField(
      input.destination_address,
      'destination_address',
    );
    const network = requireNonEmptyField(input.network, 'network').toUpperCase();
    if (network === 'TRON') {
      throw new PaymosConfigurationError(
        "Use the canonical Paymos network code 'TRC20' instead of 'TRON'.",
      );
    }
    if (isPaymosDepositOnlyNetwork(network)) {
      throw new PaymosConfigurationError(
        `Network '${network}' is deposit-only on Paymos and cannot be used for withdrawals.`,
      );
    }
    const currency = requireNonEmptyField(input.currency, 'currency').toUpperCase();
    const amount = requireNonEmptyField(input.amount, 'amount');
    if (!isValidDecimalAmount(amount)) {
      throw new PaymosConfigurationError(
        "Withdrawal amount must be a positive decimal string without leading zeros (e.g. '25.00').",
      );
    }
    if (
      typeof input.external_order_id !== 'string' ||
      input.external_order_id.trim().length === 0 ||
      countUnicodeScalars(input.external_order_id) > 200
    ) {
      throw new PaymosConfigurationError(
        'Withdrawal external_order_id must be a non-empty string of 1 to 200 characters.',
      );
    }
    return this.request('POST', '/v1/withdrawals', {
      body: {
        destination_address: destinationAddress,
        network,
        currency,
        amount,
        external_order_id: input.external_order_id.trim(),
      },
      signal: options.signal,
      idempotencyKey: options.idempotencyKey,
      credentialKind: 'payout',
    });
  }

  listWithdrawals(params = {}, options = {}) {
    const query = buildCanonicalQuery({
      status: normalizeStatusList(params.status),
      external_order_id:
        typeof params.external_order_id === 'string'
          ? params.external_order_id.trim() || undefined
          : undefined,
      created_from: params.created_from,
      created_to: params.created_to,
      cursor: params.cursor,
      limit: params.limit,
    });
    return this.request('GET', '/v1/withdrawals', {
      query,
      signal: options.signal,
      credentialKind: 'payout',
      maxRetries: options.maxRetries,
    });
  }

  getWithdrawal(id, options = {}) {
    const seg = encodePathSegment(id, 'withdrawal_id');
    return this.request('GET', `/v1/withdrawals/${seg}`, {
      signal: options.signal,
      credentialKind: 'payout',
      maxRetries: options.maxRetries,
    });
  }

  cancelWithdrawal(id, reason, options = {}) {
    const seg = encodePathSegment(id, 'withdrawal_id');
    const validReason = validateReason(reason);
    return this.request('POST', `/v1/withdrawals/${seg}/cancel`, {
      body: { reason: validReason },
      signal: options.signal,
      idempotencyKey: options.idempotencyKey,
      credentialKind: 'payout',
    });
  }

  simulateWithdrawalCompletion(id, options = {}) {
    const seg = encodePathSegment(id, 'withdrawal_id');
    return this.request('POST', `/v1/sandbox/withdrawals/${seg}/simulate-completion`, {
      signal: options.signal,
      credentialKind: 'payout',
    });
  }

  getBalances(options = {}) {
    return this.request('GET', '/v1/balances', {
      signal: options.signal,
      credentialKind: 'payout',
      maxRetries: options.maxRetries,
    });
  }
}

export function createPaymosClient(options) {
  return new PaymosClient(options);
}
