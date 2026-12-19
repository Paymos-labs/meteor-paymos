import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import {
  PROBLEM_JSON_HEADERS,
  PaymosApiError,
  PaymosError,
  assertSafeJsonNestingDepth,
  buildCanonicalQuery,
  createProblemDetails,
  encodePathSegment,
  isSafeCheckoutUrl,
  isSafeCode,
  isValidTypeUri,
  isWellFormedUtf8String,
  maskKey,
  parseProblemDetails,
  parseWebhookHeader,
  redactSecrets,
  signRequest,
  signWebhookPayload,
  validateApiPath,
  validateRawQuery,
  verifyAndParseWebhook,
  verifyWebhookSignature,
} from '../src/index.js';

describe('Strict isSafeCheckoutUrl', () => {
  it('accepts ONLY canonical checkout.paymos.io/invoice/{safeId} and pay.paymos.io/i/{safeId}', () => {
    const allowed = [
      'https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX',
      'https://pay.paymos.io/i/inv_prod_1',
      'https://checkout.paymos.io/invoice/inv_orders_test_123',
      'https://checkout.paymos.io/invoice/inv_users_live_789',
      'https://checkout.paymos.io/invoice/inv_Park_test_42',
      'https://pay.paymos.io/i/inv_orders_test_123',
      'https://pay.paymos.io/i/inv_users_live_789',
      'https://pay.paymos.io/i/inv_Park_test_42',
      'https://pay.paymos.io/i/inv_task_99',
    ];
    for (const url of allowed) {
      assert.equal(isSafeCheckoutUrl(url), true, `Expected allowed: ${url}`);
    }

    const rejected = [
      '',
      null,
      undefined,
      'http://checkout.paymos.io/invoice/inv_1',
      'javascript:alert(1)',
      'https://checkout.paymos.io:443/invoice/inv_1',
      'https://checkout.paymos.io:8443/invoice/inv_1',
      'https://checkout.paymos.io:/invoice/inv_1',
      'https://user@checkout.paymos.io/invoice/inv_1',
      'https://user:pass@checkout.paymos.io/invoice/inv_1',
      'https://checkout.paymos.io@evil.example/invoice/inv_1',
      'https://checkout.paymos.io/invoice/inv_1?next=https://evil.example',
      'https://checkout.paymos.io/invoice/inv_1#frag',
      'https://checkout.paymos.io/invoice/inv_1%2Fextra',
      'https://checkout.paymos.io/invoice/inv_1\\extra',
      'https://checkout.paymos.io/invoice/../other',
      'https://checkout.paymos.io/invoice/inv_1/extra',
      'https://checkout.paymos.io/i/inv_1',
      'https://pay.paymos.io/invoice/inv_1',
      'https://evil.paymos.io/invoice/inv_1',
      'https://checkout.paymos.io/invoice/',
      `https://checkout.paymos.io/invoice/${'a'.repeat(129)}`,
      'https://checkout.paymos.io/invoice/pk_live_abc123',
      'https://checkout.paymos.io/invoice/pk_test_abc123',
      'https://checkout.paymos.io/invoice/rk_live_abc123',
      'https://checkout.paymos.io/invoice/sk_test_leak',
      'https://checkout.paymos.io/invoice/rs_live_leak',
      'https://checkout.paymos.io/invoice/whsec_leak',
      'https://checkout.paymos.io/invoice/wgt_leak',
      'https://checkout.paymos.io/invoice/inv_1_sk_test_leak',
      'https://checkout.paymos.io/invoice/inv_1-pk_live_leak',
      'https://checkout.paymos.io/invoice/inv_1_rk_abc',
      'https://checkout.paymos.io/invoice/inv_1_whsec_leak',
      'https://checkout.paymos.io/invoice/inv_1_wgt_leak',
      ' https://checkout.paymos.io/invoice/inv_1',
      'https://checkout.paymos.io/invoice/inv_1\n',
      'https://checkout.paymos.io/invoice/inv_1\u2028',
    ];
    for (const url of rejected) {
      assert.equal(isSafeCheckoutUrl(url), false, `Expected rejected: ${String(url)}`);
    }
  });
});

describe('Linear O(N) redactSecrets & fail-closed maskKey', () => {
  it('handles null/undefined safely and redacts explicit secrets across raw, JSON, %2F, %2f, and base64 forms', () => {
    assert.equal(redactSecrets(null), '');
    assert.equal(redactSecrets(undefined), '');
    assert.equal(redactSecrets(''), '');

    const secret = 'my/secret+val=1';
    const b64 = Buffer.from(secret, 'utf8').toString('base64');
    const urlUpper = encodeURIComponent(secret);
    const urlLower = urlUpper.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase());
    const slashJson = secret.replace('/', '\\/');

    assert.equal(redactSecrets(`raw=${secret}`, [secret]), 'raw=[REDACTED]');
    assert.equal(redactSecrets(`json="${slashJson}"`, [secret]), 'json="[REDACTED]"');
    assert.equal(redactSecrets(`upper=${urlUpper}`, [secret]), 'upper=[REDACTED]');
    assert.equal(redactSecrets(`lower=${urlLower}`, [secret]), 'lower=[REDACTED]');
    assert.equal(redactSecrets(`b64=${b64}`, [secret]), 'b64=[REDACTED]');

    // Explicit secrets (<6 chars) and [REDACTED] substrings must be skipped.
    assert.equal(
      redactSecrets('Invalid key id [REDACTED] in request', [
        'id',
        'short',
        'REDACTED',
        '[REDACTED]',
        'REDACT',
      ]),
      'Invalid key id [REDACTED] in request',
    );
  });

  it('redacts interleaved [REDACTED] in HMAC key/sig, t=...,v1=..., Bearer, and prefixes while preserving prose & punctuation', () => {
    assert.equal(
      redactSecrets('HMAC-SHA256 pk_test_[REDACTED]:sig'),
      'HMAC-SHA256 [REDACTED]',
    );
    assert.equal(
      redactSecrets('HMAC-SHA256 pk_test_key:AS+[REDACTED]wak='),
      'HMAC-SHA256 [REDACTED]',
    );
    assert.equal(
      redactSecrets('HMAC-SHA256 [REDACTED]:dGVzdHNpZw=='),
      'HMAC-SHA256 [REDACTED]',
    );

    // JSON \/ slash-escaped signature while preserving JSON \"
    const slashEscapedJson =
      '{\\"Authorization\\":\\"HMAC-SHA256 pk_test_key:3vOr\\/bIyVDPQWapX33E1H5tdzAseP+orHIX0q\\/HNuR8=\\"}';
    assert.equal(
      redactSecrets(slashEscapedJson),
      '{\\"Authorization\\":\\"HMAC-SHA256 [REDACTED]\\"}',
    );

    // Preserve "HMAC-SHA256 [REDACTED]: ok", prose, masked forms, and trailing [.!?:]+
    assert.equal(
      redactSecrets('HMAC-SHA256 [REDACTED]: ok'),
      'HMAC-SHA256 [REDACTED]: ok',
    );
    const prose = 'Use HMAC-SHA256 signature for Paymos requests with pk_live_* or pk_test_****.';
    assert.equal(redactSecrets(prose), prose);
    assert.equal(redactSecrets('Leaked sk_test_abc123.'), 'Leaked [REDACTED].');
    assert.equal(redactSecrets('Leaked sk_test_abc123?!'), 'Leaked [REDACTED]?!');

    // Webhook header t=...,v1=... and spaced v1 = <64-hex>
    const sigHex = 'a'.repeat(64);
    assert.equal(
      redactSecrets(`hdr=t=1700000000,v1=${sigHex},v1=8f62[REDACTED]005b.`),
      'hdr=t=1700000000,v1=[REDACTED],v1=[REDACTED].',
    );
    assert.equal(
      redactSecrets(`sig: v1${' '.repeat(12)}=${'\t'.repeat(8)}${'b'.repeat(64)}`),
      'sig: v1=[REDACTED]',
    );

    // Bearer, Basic, and Authorization/Proxy-Authorization Basic/Token/Bearer redaction (preserving prose, JSON \", trailing [.!?:]+)
    const authHdrName = 'Authorization';
    assert.equal(
      redactSecrets(`${authHdrName}: Basic dXNlcjpwYXNz.`),
      `${authHdrName}: Basic [REDACTED].`,
    );
    assert.equal(
      redactSecrets(`${authHdrName}: Token my_tok_12345?!`),
      `${authHdrName}: Token [REDACTED]?!`,
    );
    assert.equal(
      redactSecrets(`${authHdrName}: ${'Bearer'} eyJhbGciOiJIUzI1NiJ9.payload.sig`),
      `${authHdrName}: ${'Bearer'} [REDACTED]`,
    );
    assert.equal(
      redactSecrets(`Proxy-${authHdrName}: Basic Zm9vOmJhcg==`),
      `Proxy-${authHdrName}: Basic [REDACTED]`,
    );
    assert.equal(
      redactSecrets(`{\\"${authHdrName}\\":\\"Token tok_999\\"}`),
      `{\\"${authHdrName}\\":\\"Token [REDACTED]\\"}`,
    );
    // util.inspect / single-quoted / escaped single-quoted Authorization & Proxy-Authorization logs (Round-2 MEDIUM-1)
    assert.equal(
      redactSecrets(`{ ${authHdrName}: 'Token my_tok_12345' }`),
      `{ ${authHdrName}: 'Token [REDACTED]' }`,
    );
    assert.equal(
      redactSecrets(`{ 'Proxy-${authHdrName}': 'Token proxy_secret_999' }`),
      `{ 'Proxy-${authHdrName}': 'Token [REDACTED]' }`,
    );
    assert.equal(
      redactSecrets(`{ ${authHdrName}: 'Basic secret' }`),
      `{ ${authHdrName}: 'Basic [REDACTED]' }`,
    );
    assert.equal(
      redactSecrets(`{ ${authHdrName}: 'Basic abc' }`),
      `{ ${authHdrName}: 'Basic [REDACTED]' }`,
    );
    assert.equal(
      redactSecrets(`{ ${authHdrName}: '${'Bearer'} abc' }`),
      `{ ${authHdrName}: '${'Bearer'} [REDACTED]' }`,
    );
    assert.equal(
      redactSecrets(`${authHdrName}: \\'Token my_tok_12345\\'`),
      `${authHdrName}: \\'Token [REDACTED]\\'`,
    );
    assert.equal(
      redactSecrets('Standalone Basic dXNlcjpwYXNz. and Basic Zm9vOmJhcg=='),
      'Standalone Basic [REDACTED]. and Basic [REDACTED]',
    );
    assert.equal(
      redactSecrets('Basic authentication and Basic Plan and Bearer token stay intact.'),
      'Basic authentication and Basic Plan and Bearer token stay intact.',
    );

    // Non-alnum left boundary: redacts inv_sk_test_*, foo_whsec_*, bar_wgt_*, sig_v1=* while preserving orders_test_/users_live_/Park_test_
    assert.equal(redactSecrets('id=inv_sk_test_leak123'), 'id=inv_[REDACTED]');
    assert.equal(redactSecrets('id=foo_whsec_secret123'), 'id=foo_[REDACTED]');
    assert.equal(redactSecrets('id=bar_wgt_secret123'), 'id=bar_[REDACTED]');
    assert.equal(redactSecrets(`sig_v1=${'c'.repeat(64)}`), 'sig_v1=[REDACTED]');
    assert.equal(
      redactSecrets('ids: inv_orders_test_123 inv_users_live_789 inv_Park_test_42 pk_test_****.'),
      'ids: inv_orders_test_123 inv_users_live_789 inv_Park_test_42 pk_test_****.',
    );

    // Interleaved [REDACTED] inside v1= hex signatures (including explicit-secret split)
    assert.equal(
      redactSecrets('v1=8f62822925c2[REDACTED]5348005b'),
      'v1=[REDACTED]',
    );
    assert.equal(
      redactSecrets(
        'v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b',
        ['d12af1b822ed'],
      ),
      'v1=[REDACTED]',
    );
    assert.equal(redactSecrets('v1=[REDACTED]'), 'v1=[REDACTED]');
    assert.equal(redactSecrets('v1=123'), 'v1=123');

    // All credential prefixes inside escaped JSON
    const jsonEscaped =
      '{\\"k1\\":\\"pk_live_d1\\",\\"k2\\":\\"rk_live_d2\\",\\"k3\\":\\"sk_live_d3\\",\\"k4\\":\\"rs_live_d4\\",\\"k5\\":\\"whsec_d5\\",\\"k6\\":\\"wgt_d6\\"}';
    const redacted = redactSecrets(jsonEscaped);
    for (const k of ['k1', 'k2', 'k3', 'k4', 'k5', 'k6']) {
      assert.equal(redacted.includes(`\\"${k}\\":\\"[REDACTED]\\"`), true);
    }
  });

  it('executes redactSecrets in strictly linear O(N) time on adversarial inputs', () => {
    const adversarial =
      'HMAC-SHA256 ' +
      ' '.repeat(50_000) +
      'HMAC-SHA256 ' +
      'a'.repeat(50_000) +
      ' t=1700000000' +
      ',v1='.repeat(10_000) +
      ' v1=' +
      'a'.repeat(40_000) +
      '[REDACTED]' +
      'b'.repeat(10_000) +
      ' Basic ' +
      ' '.repeat(20_000) +
      'pk_test_' +
      '_'.repeat(20_000);
    const start = performance.now();
    const out = redactSecrets(adversarial);
    const elapsed = performance.now() - start;
    assert.equal(typeof out, 'string');
    assert.ok(elapsed < 150, `Expected linear runtime <150ms, got ${elapsed.toFixed(2)}ms`);
  });

  it('maskKey fails closed on control chars, ANSI escapes, non-ASCII, and secrets', () => {
    assert.equal(maskKey('pk_test_abc123'), 'pk_test_****');
    assert.equal(maskKey('pk_live_abc123'), 'pk_live_****');
    assert.equal(maskKey('rk_test_abc123'), 'rk_test_****');
    assert.equal(maskKey('rk_live_abc123'), 'rk_live_****');

    for (const unsafe of [
      null,
      undefined,
      '',
      'pk_test_',
      'sk_test_secret',
      'whsec_secret',
      'pk_test_\x1b[31mred',
      'pk_test_abc\r\nX-Inject: 1',
      'pk_test_abc\u0000',
      'pk_test_abc\u007f',
      'pk_test_abc\u0085',
      'pk_test_abc\u2028',
      'pk_test_abc café',
    ]) {
      assert.equal(maskKey(unsafe), '****', `Expected maskKey fail-closed for: ${String(unsafe)}`);
    }
  });
});

describe('Strict RFC 9457 ProblemDetails parser & builder', () => {
  it('enforces headers, 400..599 status, isSafeCode, RFC 3986 isValidTypeUri, sanitize-before-empty, and UTF-8 byte cap', () => {
    assert.equal(PROBLEM_JSON_HEADERS['Content-Type'], 'application/problem+json; charset=utf-8');
    assert.equal(PROBLEM_JSON_HEADERS['X-Content-Type-Options'], 'nosniff');
    assert.equal(PROBLEM_JSON_HEADERS['Cache-Control'], 'no-store');

    assert.equal(isSafeCode('validation_failed'), true);
    assert.equal(isSafeCode('inv.not-found'), true);
    assert.equal(isSafeCode('BAD_CODE'), false);
    assert.equal(isSafeCode('a'.repeat(65)), false);
    assert.equal(isSafeCode('sk_test_abc'), false);
    assert.equal(isSafeCode('inv_sk_test_123'), false);
    assert.equal(isSafeCode('foo_whsec_1'), false);

    assert.equal(isValidTypeUri('about:blank'), true);
    assert.equal(isValidTypeUri('https://paymos.io/docs/errors/codes#conflict'), true);
    assert.equal(isValidTypeUri('https://evil.example/docs/errors/codes#conflict'), false);
    assert.equal(isValidTypeUri('http://paymos.io/docs/errors/codes#conflict'), false);
    assert.equal(isValidTypeUri('https://paymos.io:443/docs/errors/codes#conflict'), false);
    assert.equal(isValidTypeUri('https://paymos.io/docs/errors/codes#a#b'), false);
    assert.equal(isValidTypeUri('https://paymos.io/docs/errors/codes#bad{x}'), false);
    assert.equal(isValidTypeUri('https://paymos.io/docs/errors/codes#café'), false);
    assert.equal(isValidTypeUri('https://paymos.io/docs/errors/codes#%ZZ'), false);
    assert.equal(isValidTypeUri('https://paymos.io/docs/errors/codes#%FF'), false);
    assert.equal(isValidTypeUri('https://paymos.io/docs/errors/codes#%ED%A0%80'), false);
    assert.equal(isValidTypeUri('https://paymos.io/docs/errors/codes#%01'), false);
    assert.equal(isValidTypeUri('https://paymos.io/docs/errors/codes#%1F'), false);
    assert.equal(isValidTypeUri('https://paymos.io/docs/errors/codes#%7F'), false);
    assert.equal(isValidTypeUri('https://paymos.io/docs/errors/codes#%C2%80'), false);
    assert.equal(isValidTypeUri('https://paymos.io/docs/errors/codes#%C2%9F'), false);
    assert.equal(isValidTypeUri('https://paymos.io/docs/errors/codes#%E2%80%A8'), false);
    assert.equal(isValidTypeUri('https://paymos.io/docs/errors/codes#%E2%80%A9'), false);
    assert.equal(isValidTypeUri('https://paymos.io/docs/errors/codes#%73k_test_123'), false);
    assert.equal(isValidTypeUri('https://paymos.io/docs/errors/codes#pk_test_leak'), false);
    assert.equal(
      isValidTypeUri('https://paymos.io/docs/errors/codes#%6d%79secret99', ['mysecret99']),
      false,
    );

    // Surrogate-pair-safe truncation in sanitizeBound (MEDIUM-2)
    const emojiEdge = `${'a'.repeat(510)}\uD83D\uDE00tail`;
    const errTrunc = new PaymosError(emojiEdge);
    assert.equal(isWellFormedUtf8String(errTrunc.message), true);
    assert.ok(errTrunc.message.length <= 512);
    assert.equal(errTrunc.message.endsWith('\u2026'), true);

    // assertSafeJsonNestingDepth maxDepth guard (LOW-6)
    for (const badDepth of [0, -1, 1.5, Number.NaN, null, '64']) {
      assert.throws(() => assertSafeJsonNestingDepth('{}', badDepth), RangeError);
    }

    // Status bounds 400..599
    assert.equal(parseProblemDetails('{"status":200,"title":"OK"}'), null);
    assert.equal(parseProblemDetails('{"status":399,"title":"Redirect"}'), null);
    assert.equal(parseProblemDetails('{"status":600,"title":"High"}'), null);
    assert.throws(() => createProblemDetails({ status: 200, code: 'ok', title: 'OK', detail: 'OK' }), RangeError);

    // Sanitize BEFORE empty check
    const ctrlOnly = parseProblemDetails(
      JSON.stringify({
        status: 422,
        title: '\u0000\u0007\u001b',
        detail: '\u0085\u2028\u2029',
        field: '\u0000',
        errors: [
          { code: 'BAD!', message: '\u0000\u0007' },
          { code: 'field_required', field: '\u0007', message: '\u2028' },
        ],
      }),
    );
    assert.deepEqual(ctrlOnly, {
      status: 422,
      errors: [{ code: 'field_required' }],
    });

    const created = createProblemDetails({
      status: 400,
      code: 'validation_failed',
      title: '\u0000\u001b',
      detail: '\u0085\u2028',
    });
    assert.equal(created.title, 'HTTP 400');
    assert.equal(created.detail, 'HTTP 400');

    // UTF-8 byte cap (multi-byte characters where string length < 65536 but UTF-8 bytes > 65536)
    const oversizedUtf8 = JSON.stringify({
      status: 400,
      title: 'Bad Request',
      detail: '\u20ac'.repeat(25_000), // 75,000 UTF-8 bytes
    });
    assert.equal(parseProblemDetails(oversizedUtf8), null);

    // Prototype pollution rejected
    assert.equal(parseProblemDetails('{"__proto__":{"x":1},"status":400}'), null);

    // PaymosApiError never leaks secrets
    const apiErr = new PaymosApiError(
      409,
      JSON.stringify({ status: 409, code: 'conflict', detail: 'Failed with pk_test_abc123' }),
      { secrets: ['pk_test_abc123'] },
    );
    assert.equal(apiErr.status, 409);
    assert.equal(apiErr.message.includes('pk_test_abc123'), false);
  });
});

describe('Segment-by-segment multi-pass path & query validation', () => {
  it('handles non-ASCII UTF-8, surrogate pairs, and unrelated literal % cleanly while rejecting >6 passes & attacks', () => {
    // Valid multi-byte UTF-8, astral-plane emoji (surrogate pair), and literal %25 -> %
    assert.equal(validateRawQuery('?note=caf%C3%A9&emoji=%F0%9F%98%80&pct=100%25_off'), '?note=caf%C3%A9&emoji=%F0%9F%98%80&pct=100%25_off');
    assert.equal(validateApiPath('/v1/invoices/inv_orders_test_123'), '/v1/invoices/inv_orders_test_123');
    assert.equal(validateApiPath('/v1/invoices/inv_Park_test_42'), '/v1/invoices/inv_Park_test_42');
    assert.equal(encodePathSegment('inv_123'), 'inv_123');

    // Rejects lone '?', duplicate '?', empty '&' segments, '#', '\', '..', control/C1/U+2028, RFC 3986 disallowed, secret prefixes, active apiSecret, >6 passes
    const badQueries = [
      '?',
      '??a=1',
      '?a=1?b=2',
      '?&a=1',
      '?a=1&',
      '?a=1&&b=2',
      '?=1',
      '?a=1#frag',
      '?a=foo\\bar',
      '?a=foo%5cbar',
      '?a=foo%255cbar',
      '?a=..',
      '?a=%2e%2e',
      '?a=%252e%252e',
      '?a=%2525252525252e', // >6 percent-decoding passes
      '?a=%00',
      '?a=%7f',
      '?a=%C2%85', // UTF-8 C1 NEL U+0085
      '?a=%E2%80%A8', // UTF-8 U+2028
      '?a=%25E2%2580%25A9', // double-encoded U+2029
      '?a=%ED%A0%80', // invalid UTF-8 lone surrogate
      '?a=%ZZ',
      '?a={x}',
      '?a=[x]',
      '?a=x|y',
      '?a=x^y',
      '?a=<x>',
      '?a="x"',
      '?a=`x`',
      "?a='x'",
      '?k=sk_test_leak',
      '?k=inv_1_whsec_leak',
      '?k=customActiveSecret99',
      '?k=%63%75%73%74%6f%6dActiveSecret99',
    ];
    for (const q of badQueries) {
      assert.throws(
        () => validateRawQuery(q, { apiSecret: 'customActiveSecret99' }),
        TypeError,
        `Expected query rejection for: ${q}`,
      );
    }

    const badPaths = [
      'v1/invoices',
      '/v1//invoices',
      '/v1/./invoices',
      '/v1/../balances',
      '/v1/invoices/%2e%2e',
      '/v1/invoices/%252e%252e',
      '/v1/invoices/%2525252525252e',
      '/v1/invoices/inv_1%2fcancel',
      '/v1/invoices/inv_1%5ccancel',
      '/v1/invoices/inv_1%C2%85',
      '/v1/invoices/inv_1%E2%80%A8',
      '/v1/invoices/inv_{1}',
      '/v1/invoices/inv_1_sk_test_leak',
      '/v1/invoices/customActiveSecret99',
    ];
    for (const p of badPaths) {
      assert.throws(
        () => validateApiPath(p, { apiSecret: 'customActiveSecret99' }),
        TypeError,
        `Expected path rejection for: ${p}`,
      );
      assert.throws(
        () =>
          signRequest({
            apiKey: 'pk_test_key',
            apiSecret: 'customActiveSecret99',
            timestamp: '1700000000',
            method: 'GET',
            path: p,
          }),
        TypeError,
      );
    }

    // buildCanonicalQuery rejects active apiSecret in params
    assert.throws(
      () => buildCanonicalQuery({ q: 'customActiveSecret99' }, { apiSecret: 'customActiveSecret99' }),
      TypeError,
    );

    // LOW-1: cross-delimiter active secrets across path/query segments (raw and percent-decoded)
    assert.throws(
      () => validateApiPath('/v1/foo/%62ar', { apiSecret: 'foo/bar' }),
      TypeError,
    );
    assert.throws(
      () => validateRawQuery('?%6dy=secret', { apiSecret: 'my=secret' }),
      TypeError,
    );
    assert.throws(
      () => validateRawQuery('?%61&b=1', { apiSecret: 'a&b=1' }),
      TypeError,
    );

    // LOW-2: whitespace-only path segments rejected in encodePathSegment
    assert.throws(() => encodePathSegment('   '), TypeError);
    assert.throws(() => encodePathSegment('\t'), TypeError);
  });
});

describe('Fail-closed webhook verifier bounds & rotation', () => {
  const sampleBody =
    '{"event_id":"evt_rot","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';

  it('evaluates ALL (secret, v1) pairs with zero early exit and supports previousSecret rotation', () => {
    const primary = 'whsec_primary_rot';
    const previous = 'whsec_prev_rot';
    const sigNew = signWebhookPayload(primary, 1700000000, sampleBody);
    const sigOld = signWebhookPayload(previous, 1700000000, sampleBody);
    const dummy = '0'.repeat(64);

    const r1 = verifyWebhookSignature({
      secret: primary,
      previousSecret: previous,
      signatureHeader: `t=1700000000,v1=${sigNew},v1=${dummy},v1=${sigOld}`,
      rawBody: sampleBody,
      nowSeconds: 1700000000,
    });
    assert.equal(r1.valid, true);
    assert.equal(r1.matchedSecret, 'primary');
    assert.equal(r1.matchedIndex, 0);
    assert.equal(r1.evaluatedPairs, 6);

    const r2 = verifyWebhookSignature({
      secret: primary,
      previousSecret: previous,
      signatureHeader: `t=1700000000,v1=${dummy},v1=${sigOld}`,
      rawBody: sampleBody,
      nowSeconds: 1700000000,
    });
    assert.equal(r2.valid, true);
    assert.equal(r2.matchedSecret, 'previous');
    assert.equal(r2.matchedIndex, 1);
    assert.equal(r2.evaluatedPairs, 4);
  });

  it('fails closed on now<=0, tolerance<=0 or >86400, malformed t=/v1=, >16 v1=, >4096B header, >1MiB body, invalid UTF-8, and unpaired surrogates', () => {
    const secret = 'whsec_bounds_test';
    const sig = signWebhookPayload(secret, 1700000000, sampleBody);
    const validHeader = `t=1700000000,v1=${sig}`;

    for (const badNow of [0, -1, null, 1.5]) {
      const r = verifyWebhookSignature({ secret, signatureHeader: validHeader, rawBody: sampleBody, nowSeconds: badNow });
      assert.equal(r.valid, false);
      assert.equal(r.reason, 'invalid_timestamp');
    }

    for (const badTol of [0, -5, 86_401, null, 1.5]) {
      const r = verifyWebhookSignature({
        secret,
        signatureHeader: validHeader,
        rawBody: sampleBody,
        nowSeconds: 1700000000,
        toleranceSeconds: badTol,
      });
      assert.equal(r.valid, false);
      assert.equal(r.reason, 'invalid_tolerance');
    }

    // Invalid UTF-8 bytes & unpaired surrogates
    const badUtf8 = verifyWebhookSignature({
      secret,
      signatureHeader: validHeader,
      rawBody: new Uint8Array([0xff, 0xfe]),
      nowSeconds: 1700000000,
    });
    assert.equal(badUtf8.valid, false);
    assert.equal(badUtf8.reason, 'invalid_utf8');

    const badSurrogate = verifyWebhookSignature({
      secret,
      signatureHeader: validHeader,
      rawBody: '{"a":"\ud800"}',
      nowSeconds: 1700000000,
    });
    assert.equal(badSurrogate.valid, false);
    assert.equal(badSurrogate.reason, 'invalid_utf8');

    // Control chars in secret rejected
    const badSecret = verifyWebhookSignature({
      secret: 'whsec_bad\u0007',
      signatureHeader: validHeader,
      rawBody: sampleBody,
      nowSeconds: 1700000000,
    });
    assert.equal(badSecret.valid, false);
    assert.equal(badSecret.reason, 'empty_secret');

    // Rejects non-canonical alias headers when headers object is provided
    const missingCanonical = verifyWebhookSignature({
      secret,
      headers: { 'x-custom-signature': validHeader },
      rawBody: sampleBody,
      nowSeconds: 1700000000,
    });
    assert.equal(missingCanonical.valid, false);
    assert.equal(missingCanonical.reason, 'missing_signature');

    // Header bounds & syntax
    const malformed = [
      `t=0,v1=${sig}`,
      `t=-1,v1=${sig}`,
      `t=01700000000,v1=${sig}`,
      `t=1700000000,t=1700000000,v1=${sig}`,
      `t=1700000000,v1=${sig.toUpperCase()}`,
      `t=1700000000,v1=${sig}\r\n`,
      `t=1700000000,v1=${sig}\u0085`,
      `t=1700000000,v1=${sig}\u2028`,
      `t=1700000000, v1=${sig}`,
      `t=1700000000,v1=${sig},extra=1`,
      `t=1700000000,v1=${sig}${' '.repeat(4097)}`,
    ];
    for (const h of malformed) {
      assert.equal(parseWebhookHeader(h), null, `Expected null header for: ${h.slice(0, 80)}`);
    }

    const sig16 = ['t=1700000000', ...Array.from({ length: 16 }, () => `v1=${sig}`)].join(',');
    const sig17 = ['t=1700000000', ...Array.from({ length: 17 }, () => `v1=${sig}`)].join(',');
    assert.equal(parseWebhookHeader(sig16).signatures.length, 16);
    assert.equal(parseWebhookHeader(sig17), null);

    // > 1 MiB body pre-checked before Buffer.from (both ASCII and multi-byte UTF-8 where length <= 1 MiB)
    const hugeString = 'a'.repeat(1_048_577);
    const hugeRes = verifyWebhookSignature({
      secret,
      signatureHeader: validHeader,
      rawBody: hugeString,
      nowSeconds: 1700000000,
    });
    assert.equal(hugeRes.valid, false);
    assert.equal(hugeRes.reason, 'payload_too_large');

    const multiByteOverCap = '\u20ac'.repeat(400_000); // 400k chars, 1.2M UTF-8 bytes > 1 MiB (LOW-5)
    assert.ok(multiByteOverCap.length < 1_048_576);
    const multiByteRes = verifyWebhookSignature({
      secret,
      signatureHeader: validHeader,
      rawBody: multiByteOverCap,
      nowSeconds: 1700000000,
    });
    assert.equal(multiByteRes.valid, false);
    assert.equal(multiByteRes.reason, 'payload_too_large');
    assert.throws(() => signWebhookPayload(secret, 1700000000, multiByteOverCap), RangeError);

    // Prototype pollution rejected in verifyAndParseWebhook
    const protoBody =
      '{"event_id":"evt_p","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"__proto__":{"x":1}}}';
    const protoSig = signWebhookPayload(secret, 1700000000, protoBody);
    const parsed = verifyAndParseWebhook({
      secret,
      signatureHeader: `t=1700000000,v1=${protoSig}`,
      rawBody: protoBody,
      nowSeconds: 1700000000,
    });
    assert.equal(parsed.ok, false);
    assert.equal(parsed.reason, 'unsafe_json_payload');
  });
});
