import assert from 'node:assert/strict';
import http from 'node:http';
import { describe, it } from 'node:test';

import {
  PaymosConfigurationError,
  buildWebhookSignatureHeader,
  createMeteorWebhookMiddleware,
  signWebhookPayload,
} from '../src/index.js';

async function withWebhookServer(middlewareOptions, run) {
  const middleware = createMeteorWebhookMiddleware(middlewareOptions);
  const server = http.createServer((req, res) => {
    void middleware(req, res, () => {
      res.writeHead(404);
      res.end();
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const url = `http://127.0.0.1:${port}/paymos/webhook`;
  try {
    return await run(url, port);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

function rawHttpRequest({ port, method = 'POST', headers = {}, chunks = [] }) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        path: '/paymos/webhook',
        method,
        headers,
      },
      (res) => {
        const bufs = [];
        res.on('data', (c) => bufs.push(c));
        res.on('end', () =>
          resolve({
            status: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(bufs).toString('utf8'),
          }),
        );
      },
    );
    req.on('error', (err) => {
      // Early socket close after 413 response may race with client write.
      if (err.code === 'ECONNRESET' || err.code === 'EPIPE') return;
      reject(err);
    });
    for (const chunk of chunks) {
      if (req.destroyed) break;
      req.write(chunk);
    }
    req.end();
  });
}

function assertRfc9457Problem(res, expectedStatus, expectedCode) {
  assert.equal(res.status, expectedStatus);
  assert.equal(res.headers['content-type'], 'application/problem+json; charset=utf-8');
  assert.equal(res.headers['x-content-type-options'], 'nosniff');
  assert.equal(res.headers['cache-control'], 'no-store');
  const doc = JSON.parse(res.body);
  assert.equal(doc.status, expectedStatus);
  assert.equal(doc.code, expectedCode);
  assert.equal(doc.type, `https://paymos.io/docs/errors/codes#${expectedCode}`);
  assert.equal('error' in doc, false, 'Must not emit legacy { error } envelope');
  return doc;
}

describe('createMeteorWebhookMiddleware (WebApp.connectHandlers compatible)', () => {
  const secret = 'whsec_meteor_primary';
  const previousSecret = 'whsec_meteor_previous';
  const now = 1700000000;
  const sampleEvent = JSON.stringify({
    event_id: 'evt_meteor_1',
    event_type: 'invoice.paid',
    version: 1,
    occurred_at: now,
    data: { invoice_id: 'inv_meteor_1', status: 'paid' },
  });

  it('verifies canonical X-Webhook-Signature, supports previousSecret rotation, and invokes onEvent', async () => {
    const received = [];
    await withWebhookServer(
      {
        secret,
        previousSecret,
        toleranceSeconds: 300,
        nowSeconds: () => now,
        async onEvent(event, ctx) {
          received.push({ event, matchedSecret: ctx.verification.matchedSecret, rawLen: ctx.rawBody.byteLength });
        },
      },
      async (_url, port) => {
        // Primary secret
        const hdrPrimary = buildWebhookSignatureHeader({
          secret,
          timestamp: now,
          rawBody: sampleEvent,
        });
        const r1 = await rawHttpRequest({
          port,
          headers: {
            'Content-Type': 'application/json; charset=utf-8',
            'X-Webhook-Signature': hdrPrimary,
          },
          chunks: [sampleEvent],
        });
        assert.equal(r1.status, 200);
        assert.deepEqual(JSON.parse(r1.body), { received: true, event_id: 'evt_meteor_1' });
        assert.equal(received[0].matchedSecret, 'primary');

        // Previous secret rotation
        const hdrPrev = buildWebhookSignatureHeader({
          secret: previousSecret,
          timestamp: now,
          rawBody: sampleEvent,
        });
        const r2 = await rawHttpRequest({
          port,
          headers: {
            'Content-Type': 'application/json',
            'X-Webhook-Signature': hdrPrev,
          },
          chunks: [sampleEvent],
        });
        assert.equal(r2.status, 200);
        assert.equal(received[1].matchedSecret, 'previous');
      },
    );
  });

  it('returns strict RFC 9457 ProblemDetails for 405, 415, 401 (missing/skew/bad/duplicate/alias), 400, 413 (streaming), and 500 with ZERO exception leaks', async () => {
    let observerCalled = false;
    await withWebhookServer(
      {
        secret,
        toleranceSeconds: 300,
        maxBodyBytes: 1024,
        nowSeconds: now,
        async onEvent(event) {
          if (event.event_id === 'evt_explode') {
            throw new Error('SECRET_DB_CONN_STRING_LEAK_sk_test_9999');
          }
        },
        onError() {
          observerCalled = true;
        },
      },
      async (_url, port) => {
        // 405 Method Not Allowed
        const r405 = await rawHttpRequest({ port, method: 'GET' });
        assertRfc9457Problem(r405, 405, 'method_not_allowed');
        assert.equal(r405.headers.allow, 'POST');

        // 415 Unsupported Media Type
        const r415 = await rawHttpRequest({
          port,
          headers: {
            'Content-Type': 'text/plain',
            'X-Webhook-Signature': buildWebhookSignatureHeader({
              secret,
              timestamp: now,
              rawBody: sampleEvent,
            }),
          },
          chunks: [sampleEvent],
        });
        assertRfc9457Problem(r415, 415, 'unsupported_media_type');

        // 401 Missing X-Webhook-Signature (non-canonical alias header must be ignored!)
        const validSig = buildWebhookSignatureHeader({ secret, timestamp: now, rawBody: sampleEvent });
        const rAlias = await rawHttpRequest({
          port,
          headers: {
            'Content-Type': 'application/json',
            'X-Custom-Webhook-Signature': validSig,
          },
          chunks: [sampleEvent],
        });
        assertRfc9457Problem(rAlias, 401, 'invalid_signature');

        // 401 Duplicate X-Webhook-Signature headers
        const rDup = await rawHttpRequest({
          port,
          headers: {
            'Content-Type': 'application/json',
            'X-Webhook-Signature': [validSig, validSig],
          },
          chunks: [sampleEvent],
        });
        assertRfc9457Problem(rDup, 401, 'invalid_signature');

        // 401 Timestamp skew
        const staleSig = buildWebhookSignatureHeader({
          secret,
          timestamp: now - 600,
          rawBody: sampleEvent,
        });
        const rSkew = await rawHttpRequest({
          port,
          headers: {
            'Content-Type': 'application/json',
            'X-Webhook-Signature': staleSig,
          },
          chunks: [sampleEvent],
        });
        assertRfc9457Problem(rSkew, 401, 'timestamp_skew');

        // 401 Tampered body
        const rTamper = await rawHttpRequest({
          port,
          headers: {
            'Content-Type': 'application/json',
            'X-Webhook-Signature': validSig,
          },
          chunks: [sampleEvent.replace('inv_meteor_1', 'inv_evil_1')],
        });
        assertRfc9457Problem(rTamper, 401, 'invalid_signature');

        // 413 Pre-check via Content-Length
        const r413Header = await rawHttpRequest({
          port,
          headers: {
            'Content-Type': 'application/json',
            'Content-Length': '2048',
            'X-Webhook-Signature': validSig,
          },
          chunks: ['x'.repeat(2048)],
        });
        assertRfc9457Problem(r413Header, 413, 'payload_too_large');

        // 413 Streaming chunked body exceeding maxBodyBytes WITHOUT Content-Length
        const r413Stream = await rawHttpRequest({
          port,
          headers: {
            'Content-Type': 'application/json',
            'Transfer-Encoding': 'chunked',
            'X-Webhook-Signature': validSig,
          },
          chunks: [Buffer.alloc(600, 0x61), Buffer.alloc(600, 0x62)],
        });
        assertRfc9457Problem(r413Stream, 413, 'payload_too_large');

        // 400 Invalid JSON signed with valid secret
        const invalidJsonBody = '{not valid json';
        const r400Json = await rawHttpRequest({
          port,
          headers: {
            'Content-Type': 'application/json',
            'X-Webhook-Signature': `t=${now},v1=${signWebhookPayload(secret, now, invalidJsonBody)}`,
          },
          chunks: [invalidJsonBody],
        });
        assertRfc9457Problem(r400Json, 400, 'invalid_json');

        // 400 Prototype pollution payload signed with valid secret
        const protoBody =
          '{"event_id":"evt_p","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"__proto__":{"x":1}}}';
        const r400Proto = await rawHttpRequest({
          port,
          headers: {
            'Content-Type': 'application/json',
            'X-Webhook-Signature': `t=${now},v1=${signWebhookPayload(secret, now, protoBody)}`,
          },
          chunks: [protoBody],
        });
        assertRfc9457Problem(r400Proto, 400, 'invalid_payload');

        // 500 Handler throws sensitive internal error -> ZERO exception leak in HTTP response!
        const explodeBody = JSON.stringify({
          event_id: 'evt_explode',
          event_type: 'invoice.paid',
          version: 1,
          occurred_at: now,
          data: { invoice_id: 'inv_x' },
        });
        const r500 = await rawHttpRequest({
          port,
          headers: {
            'Content-Type': 'application/json',
            'X-Webhook-Signature': buildWebhookSignatureHeader({
              secret,
              timestamp: now,
              rawBody: explodeBody,
            }),
          },
          chunks: [explodeBody],
        });
        const doc500 = assertRfc9457Problem(r500, 500, 'webhook_handler_error');
        assert.equal(r500.body.includes('SECRET_DB_CONN_STRING'), false);
        assert.equal(r500.body.includes('sk_test_9999'), false);
        assert.equal(doc500.detail, 'An internal error occurred while processing the webhook event.');
        assert.equal(observerCalled, true);
      },
    );
  });

  it('enforces strict Content-Type, Content-Length/Transfer-Encoding, mixed-case headers, eager secret validation, and Uint8Array rawBody (MEDIUM-4 & LOW-3)', async () => {
    // LOW-3: eager secret / previousSecret / rotation-cap validation at middleware setup
    assert.throws(
      () => createMeteorWebhookMiddleware({ secret: 'whsec_bad\u0007' }),
      PaymosConfigurationError,
    );
    assert.throws(
      () => createMeteorWebhookMiddleware({ secret: 'whsec_ok', previousSecret: '   ' }),
      PaymosConfigurationError,
    );
    assert.throws(
      () => createMeteorWebhookMiddleware({ secret: 'whsec_ok', previousSecret: 'whsec_bad\n' }),
      PaymosConfigurationError,
    );
    assert.throws(
      () =>
        createMeteorWebhookMiddleware({
          secret: Array.from({ length: 9 }, (_, i) => `whsec_rot_${i}`),
        }),
      PaymosConfigurationError,
    );
    assert.throws(
      () =>
        createMeteorWebhookMiddleware({
          secret: Array.from({ length: 8 }, (_, i) => `whsec_rot_${i}`),
          previousSecret: 'whsec_rot_extra',
        }),
      PaymosConfigurationError,
    );

    // Direct Connect-handler invocation (without Node HTTP parser) to test synthetic/mixed-case headers & Uint8Array rawBody
    const received = [];
    const mw = createMeteorWebhookMiddleware({
      secret,
      toleranceSeconds: 300,
      maxBodyBytes: 1024,
      nowSeconds: now,
      onEvent(ev) {
        received.push(ev.event_id);
      },
    });

    const invokeDirect = async (req) => {
      let status = 0;
      let respHeaders = {};
      let body = '';
      const res = {
        writableEnded: false,
        headersSent: false,
        writeHead(s, h) {
          status = s;
          respHeaders = {};
          for (const [k, v] of Object.entries(h)) respHeaders[k.toLowerCase()] = v;
          this.headersSent = true;
        },
        end(b, cb) {
          body = b || '';
          this.writableEnded = true;
          if (typeof cb === 'function') cb();
        },
      };
      await mw(req, res);
      return { status, headers: respHeaders, body };
    };

    const validSig = buildWebhookSignatureHeader({ secret, timestamp: now, rawBody: sampleEvent });
    const rawUint8 = new Uint8Array(Buffer.from(sampleEvent, 'utf8'));
    assert.equal(Buffer.isBuffer(rawUint8), false);

    // Non-Buffer Uint8Array rawBody + valid charset="UTF-8" accepted
    const rOk = await invokeDirect({
      method: 'POST',
      headers: {
        'Content-Type': 'Application/JSON; Charset="UTF-8"',
        'Content-Length': String(rawUint8.byteLength),
        'X-Webhook-Signature': validSig,
      },
      rawBody: rawUint8,
    });
    assert.equal(rOk.status, 200);
    assert.deepEqual(received, ['evt_meteor_1']);

    // Strict Content-Type rejections (application/evil+json, non-UTF-8 charset, duplicate Content-Type)
    for (const badReq of [
      {
        method: 'POST',
        headers: { 'content-type': 'application/evil+json', 'x-webhook-signature': validSig },
        rawBody: rawUint8,
      },
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json; charset=iso-8859-1',
          'x-webhook-signature': validSig,
        },
        rawBody: rawUint8,
      },
      {
        method: 'POST',
        rawHeaders: [
          'Content-Type',
          'application/json',
          'Content-Type',
          'application/json',
          'X-Webhook-Signature',
          validSig,
        ],
        headers: { 'content-type': 'application/json', 'x-webhook-signature': validSig },
        rawBody: rawUint8,
      },
    ]) {
      const r = await invokeDirect(badReq);
      assertRfc9457Problem(r, 415, 'unsupported_media_type');
    }

    // Strict Content-Length / Transfer-Encoding smuggling & mismatch checks -> 400
    for (const badClReq of [
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': '10, 10',
          'x-webhook-signature': validSig,
        },
        rawBody: rawUint8,
      },
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': '010',
          'x-webhook-signature': validSig,
        },
        rawBody: rawUint8,
      },
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': 'abc',
          'x-webhook-signature': validSig,
        },
        rawBody: rawUint8,
      },
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': String(rawUint8.byteLength),
          'transfer-encoding': 'chunked',
          'x-webhook-signature': validSig,
        },
        rawBody: rawUint8,
      },
      {
        method: 'POST',
        rawHeaders: [
          'Content-Type',
          'application/json',
          'Content-Length',
          String(rawUint8.byteLength),
          'Content-Length',
          '99',
          'X-Webhook-Signature',
          validSig,
        ],
        headers: {
          'content-type': 'application/json',
          'content-length': String(rawUint8.byteLength),
          'x-webhook-signature': validSig,
        },
        rawBody: rawUint8,
      },
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': String(rawUint8.byteLength + 1),
          'x-webhook-signature': validSig,
        },
        rawBody: rawUint8,
      },
    ]) {
      const r = await invokeDirect(badClReq);
      assertRfc9457Problem(r, 400, 'invalid_payload');
    }

    // Mixed-case duplicate X-Webhook-Signature in req.headers WITHOUT req.rawHeaders -> 401
    const rMixedDup = await invokeDirect({
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'X-Webhook-Signature': validSig,
        'x-webhook-signature': validSig,
      },
      rawBody: rawUint8,
    });
    assertRfc9457Problem(rMixedDup, 401, 'invalid_signature');

    // Oversized Uint8Array rawBody -> 413
    const rHugeUint8 = await invokeDirect({
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': validSig,
      },
      rawBody: new Uint8Array(2048),
    });
    assertRfc9457Problem(rHugeUint8, 413, 'payload_too_large');
  });

  it('R10-A5-07: enforces explicit whsec_live_/whsec_test_ matched secret prefix vs strict boolean data.is_test before onEvent', async () => {
    const liveSecret = 'whsec_live_meteor_prod';
    const testSecret = 'whsec_test_meteor_sandbox';

    const makeBody = (data, eventId = 'evt_meteor_env') =>
      JSON.stringify({
        event_id: eventId,
        event_type: 'invoice.paid',
        version: 1,
        occurred_at: now,
        data,
      });

    // 1. whsec_live_* rejects true, missing, null, strings, numbers with 403 environment_mismatch before onEvent
    let liveCalls = 0;
    await withWebhookServer(
      {
        secret: liveSecret,
        toleranceSeconds: 300,
        nowSeconds: now,
        async onEvent() {
          liveCalls += 1;
        },
      },
      async (_url, port) => {
        for (const badData of [
          { invoice_id: 'inv_1', is_test: true },
          { invoice_id: 'inv_2' },
          { invoice_id: 'inv_3', is_test: null },
          { invoice_id: 'inv_4', is_test: 'false' },
          { invoice_id: 'inv_5', is_test: 0 },
          { invoice_id: 'inv_6', is_test: 1 },
        ]) {
          const raw = makeBody(badData);
          const res = await rawHttpRequest({
            port,
            headers: {
              'Content-Type': 'application/json',
              'X-Webhook-Signature': buildWebhookSignatureHeader({
                secret: liveSecret,
                timestamp: now,
                rawBody: raw,
              }),
            },
            chunks: [raw],
          });
          assertRfc9457Problem(res, 403, 'environment_mismatch');
        }
        assert.equal(liveCalls, 0);

        const okRaw = makeBody({ invoice_id: 'inv_ok', is_test: false }, 'evt_meteor_live_ok');
        const okRes = await rawHttpRequest({
          port,
          headers: {
            'Content-Type': 'application/json',
            'X-Webhook-Signature': buildWebhookSignatureHeader({
              secret: liveSecret,
              timestamp: now,
              rawBody: okRaw,
            }),
          },
          chunks: [okRaw],
        });
        assert.equal(okRes.status, 200);
        assert.equal(liveCalls, 1);
      },
    );

    // 2. Dual-secret rotation (secret: whsec_live_*, previousSecret: whsec_test_*) tracks exact matched secret
    let rotCalls = 0;
    await withWebhookServer(
      {
        secret: liveSecret,
        previousSecret: testSecret,
        toleranceSeconds: 300,
        nowSeconds: now,
        async onEvent() {
          rotCalls += 1;
        },
      },
      async (_url, port) => {
        // Signed with previousSecret (whsec_test_*) but payload says is_test: false -> 403
        const mismatchRaw = makeBody({ invoice_id: 'inv_rot', is_test: false }, 'evt_rot_bad');
        const rMismatch = await rawHttpRequest({
          port,
          headers: {
            'Content-Type': 'application/json',
            'X-Webhook-Signature': buildWebhookSignatureHeader({
              secret: testSecret,
              timestamp: now,
              rawBody: mismatchRaw,
            }),
          },
          chunks: [mismatchRaw],
        });
        assertRfc9457Problem(rMismatch, 403, 'environment_mismatch');
        assert.equal(rotCalls, 0);

        // Signed with previousSecret (whsec_test_*) and payload says is_test: true -> 200
        const okTestRaw = makeBody({ invoice_id: 'inv_rot', is_test: true }, 'evt_rot_test_ok');
        const rOkTest = await rawHttpRequest({
          port,
          headers: {
            'Content-Type': 'application/json',
            'X-Webhook-Signature': buildWebhookSignatureHeader({
              secret: testSecret,
              timestamp: now,
              rawBody: okTestRaw,
            }),
          },
          chunks: [okTestRaw],
        });
        assert.equal(rOkTest.status, 200);

        // Signed with primary secret (whsec_live_*) and payload says is_test: false -> 200
        const okLiveRaw = makeBody({ invoice_id: 'inv_rot', is_test: false }, 'evt_rot_live_ok');
        const rOkLive = await rawHttpRequest({
          port,
          headers: {
            'Content-Type': 'application/json',
            'X-Webhook-Signature': buildWebhookSignatureHeader({
              secret: liveSecret,
              timestamp: now,
              rawBody: okLiveRaw,
            }),
          },
          chunks: [okLiveRaw],
        });
        assert.equal(rOkLive.status, 200);
        assert.equal(rotCalls, 2);
      },
    );

    // 3. Generic unprefixed whsec_* remains backwards compatible without data.is_test
    let genCalls = 0;
    await withWebhookServer(
      {
        secret: 'whsec_generic_meteor',
        toleranceSeconds: 300,
        nowSeconds: now,
        async onEvent() {
          genCalls += 1;
        },
      },
      async (_url, port) => {
        const genRaw = makeBody({ invoice_id: 'inv_gen' }, 'evt_meteor_gen');
        const rGen = await rawHttpRequest({
          port,
          headers: {
            'Content-Type': 'application/json',
            'X-Webhook-Signature': buildWebhookSignatureHeader({
              secret: 'whsec_generic_meteor',
              timestamp: now,
              rawBody: genRaw,
            }),
          },
          chunks: [genRaw],
        });
        assert.equal(rGen.status, 200);
        assert.equal(genCalls, 1);
      },
    );
  });
});
