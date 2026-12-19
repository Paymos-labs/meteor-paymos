import assert from 'node:assert/strict';
import http from 'node:http';
import { describe, it } from 'node:test';
import util from 'node:util';

import {
  DEFAULT_MAX_RESPONSE_BYTES,
  PAYMOS_API_ORIGIN,
  PAYMOS_TIMESTAMP_HEADER,
  PaymosApiError,
  PaymosClient,
  PaymosConfigurationError,
  PaymosError,
  normalizeApiBaseUrl,
  parseRetryAfterMs,
} from '../src/index.js';
import { nodeHttpTransport } from '../src/client.js';

async function withMockServer(handler, run) {
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  try {
    return await run(baseUrl);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

function readReqBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

describe('PaymosClient origin lock, credential isolation, retries, redirects & 2 MiB response cap', () => {
  it('locks baseUrl strictly to https://api.paymos.io by default and forbids http:// for live keys', () => {
    assert.equal(normalizeApiBaseUrl(undefined), PAYMOS_API_ORIGIN);
    assert.equal(normalizeApiBaseUrl('https://api.paymos.io/'), PAYMOS_API_ORIGIN);
    assert.equal(
      normalizeApiBaseUrl('http://127.0.0.1:4567', { allowLoopbackHttp: true }),
      'http://127.0.0.1:4567',
    );

    const rejected = [
      'http://api.paymos.io',
      'https://api.paymos.io:443',
      'https://api.paymos.io:8443',
      'https://user@api.paymos.io',
      'https://api.paymos.io/v1',
      'https://api.paymos.io/?a=1',
      'https://api.paymos.io/#frag',
      'https://evil.example',
      'http://127.0.0.1:4567', // rejected unless allowLoopbackHttp: true
    ];
    for (const url of rejected) {
      assert.throws(() => normalizeApiBaseUrl(url), PaymosConfigurationError);
    }

    // Live keys NEVER allow http:// even on loopback with allowLoopbackHttp: true
    assert.throws(
      () =>
        new PaymosClient({
          apiKey: 'pk_live_key1',
          apiSecret: 'sk_live_sec1',
          baseUrl: 'http://127.0.0.1:9999',
          allowLoopbackHttp: true,
        }),
      PaymosConfigurationError,
    );

    // Mismatched test/live key + secret rejected
    assert.throws(
      () =>
        new PaymosClient({
          apiKey: 'pk_test_key1',
          apiSecret: 'sk_live_sec1',
        }),
      PaymosConfigurationError,
    );

    // Credentials are private (WeakMap) and never leak via JSON.stringify, Object.keys, or util.inspect
    const client = new PaymosClient({
      apiKey: 'pk_test_visible1',
      apiSecret: 'sk_test_hidden99',
      payoutApiKey: 'rk_test_visible2',
      payoutApiSecret: 'sk_test_hidden88',
    });
    const jsonDump = JSON.stringify(client);
    const inspectDump = util.inspect(client);
    for (const leaked of ['pk_test_visible1', 'sk_test_hidden99', 'rk_test_visible2', 'sk_test_hidden88']) {
      assert.equal(jsonDump.includes(leaked), false);
      assert.equal(inspectDump.includes(leaked), false);
    }
    assert.equal(jsonDump.includes('pk_test_****'), true);
    assert.equal(jsonDump.includes('rk_test_****'), true);
    assert.equal(Object.keys(client).includes('apiSecret'), false);
  });

  it('calls all canonical Paymos Merchant API endpoints including flat InvoiceListItemContract and JSON cancelInvoice', async () => {
    const recorded = [];
    await withMockServer(
      async (req, res) => {
        const body = await readReqBody(req);
        recorded.push({
          method: req.method,
          url: req.url,
          headers: req.headers,
          body,
        });

        res.writeHead(200, { 'Content-Type': 'application/json' });
        if (req.url === '/v1/time') {
          res.end(JSON.stringify({ server_time: 1700000000 }));
        } else if (req.method === 'GET' && req.url.startsWith('/v1/invoices?')) {
          // Flat InvoiceListItemContract fields (no nested order object)
          res.end(
            JSON.stringify({
              items: [
                {
                  invoice_id: 'inv_flat_1',
                  project_id: 'prj_1',
                  external_order_id: 'ord-1',
                  client_id: 'cli_1',
                  status: 'paid',
                  is_final: true,
                  is_test: true,
                  amount: '47.00',
                  currency: 'USD',
                  network: 'TRC20',
                  created_at: 1700000000,
                  expires_at: 1700003600,
                  completed_at: 1700000100,
                  paid_late_at: null,
                },
              ],
              next_cursor: 'cur_2',
            }),
          );
        } else if (req.url === '/v1/balances') {
          res.end(JSON.stringify([{ currency: 'USDT', available: '120.50', pending: '0.00' }]));
        } else {
          res.end(JSON.stringify({ ok: true, path: req.url, method: req.method }));
        }
      },
      async (baseUrl) => {
        const client = new PaymosClient({
          apiKey: 'pk_test_key',
          apiSecret: 'sk_test_secret',
          payoutApiKey: 'rk_test_key',
          payoutApiSecret: 'sk_test_secret',
          baseUrl,
          allowLoopbackHttp: true,
          clock: () => 1700000000 * 1000,
        });

        const time = await client.getTime();
        assert.equal(time.server_time, 1700000000);

        await client.createInvoice({
          project_id: 'prj_1',
          amount: '47.00',
          currency: 'USD',
          external_order_id: 'ord-1',
          products: [{ title: 'Plan', description: null, quantity: 1, unit_amount: '47.00' }],
        });
        const createReq = recorded.at(-1);
        assert.equal(createReq.method, 'POST');
        assert.equal(createReq.url, '/v1/invoices');
        assert.equal(createReq.headers['content-type'], 'application/json');
        assert.ok(createReq.headers.authorization.startsWith('HMAC-SHA256 pk_test_key:'));
        assert.equal(createReq.headers[PAYMOS_TIMESTAMP_HEADER.toLowerCase()], '1700000000');
        // Null product description omitted per contract.json
        assert.equal('description' in JSON.parse(createReq.body).products[0], false);

        const listPage = await client.listInvoices({
          project_id: 'prj/a',
          limit: 50,
          status: ['paid_over', 'paid'],
        });
        assert.equal(listPage.items.length, 1);
        assert.equal(listPage.items[0].invoice_id, 'inv_flat_1');
        assert.equal(listPage.items[0].external_order_id, 'ord-1');
        assert.equal(listPage.items[0].amount, '47.00');
        assert.equal(listPage.items[0].currency, 'USD');
        assert.equal(listPage.next_cursor, 'cur_2');
        const listReq = recorded.at(-1);
        assert.equal(
          listReq.url,
          '/v1/invoices?limit=50&project_id=prj%2Fa&status=paid&status=paid_over',
        );
        // Must match exact contract get_query_signing signature!
        assert.equal(
          listReq.headers.authorization,
          'HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=',
        );

        await client.getInvoice('inv_flat_1');
        assert.equal(recorded.at(-1).url, '/v1/invoices/inv_flat_1');

        await client.cancelInvoice('inv_flat_1', 'Customer requested cancel');
        const cancelReq = recorded.at(-1);
        assert.equal(cancelReq.method, 'POST');
        assert.equal(cancelReq.url, '/v1/invoices/inv_flat_1/cancel');
        assert.equal(cancelReq.headers['content-type'], 'application/json');
        assert.deepEqual(JSON.parse(cancelReq.body), { reason: 'Customer requested cancel' });

        await client.confirmInvoicePayment('inv_flat_1', { currency: 'USDT', network: 'TRC20' });
        assert.equal(recorded.at(-1).url, '/v1/invoices/inv_flat_1/confirm-payment');

        await client.createPaymentChannel({ project_id: 'prj_1', external_id: 'user-1' });
        assert.equal(recorded.at(-1).url, '/v1/payment-channels');
        await client.listPaymentChannels({ project_id: 'prj_1', limit: 20 });
        assert.equal(recorded.at(-1).url, '/v1/payment-channels?limit=20&project_id=prj_1');
        await client.getPaymentChannel('pc_1');
        assert.equal(recorded.at(-1).url, '/v1/payment-channels/pc_1');

        await client.createRefund({
          invoice_id: 'inv_flat_1',
          mode: 'full',
          external_order_id: 'ref-1',
        });
        assert.equal(recorded.at(-1).url, '/v1/refunds');
        await client.listRefunds({ invoice_id: 'inv_flat_1' });
        assert.equal(recorded.at(-1).url, '/v1/refunds?invoice_id=inv_flat_1');
        await client.getRefund('wdr_ref_1');
        assert.equal(recorded.at(-1).url, '/v1/refunds/wdr_ref_1');

        // Forbidden refund fields rejected client-side
        assert.throws(
          () =>
            client.createRefund({
              invoice_id: 'inv_flat_1',
              mode: 'full',
              external_order_id: 'ref-2',
              amount: '10.00',
            }),
          PaymosConfigurationError,
        );

        // Withdrawals & balances use Payout rk_* key and reject deposit-only NEAR/SUI
        assert.throws(
          () =>
            client.createWithdrawal({
              destination_address: 'addr1',
              network: 'NEAR',
              currency: 'USDT',
              amount: '10.00',
              external_order_id: 'wdr-near',
            }),
          PaymosConfigurationError,
        );
        assert.throws(
          () =>
            client.createWithdrawal({
              destination_address: 'addr1',
              network: 'SUI',
              currency: 'USDC',
              amount: '10.00',
              external_order_id: 'wdr-sui',
            }),
          PaymosConfigurationError,
        );

        await client.createWithdrawal({
          destination_address: 'TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE',
          network: 'TRC20',
          currency: 'USDT',
          amount: '25.00',
          external_order_id: 'wdr-1',
        });
        assert.ok(recorded.at(-1).headers.authorization.startsWith('HMAC-SHA256 rk_test_key:'));

        await client.listWithdrawals({ limit: 10 });
        assert.equal(recorded.at(-1).url, '/v1/withdrawals?limit=10');
        await client.getWithdrawal('wdr_1');
        assert.equal(recorded.at(-1).url, '/v1/withdrawals/wdr_1');

        const balances = await client.getBalances();
        assert.equal(balances[0].currency, 'USDT');
        assert.ok(recorded.at(-1).headers.authorization.startsWith('HMAC-SHA256 rk_test_key:'));
      },
    );
  });

  it('retries GET-only on 5xx, 429 (honoring safe Retry-After), and network errors, while NEVER retrying POST', async () => {
    const delays = [];
    let getCalls = 0;
    let postCalls = 0;

    const fakeFetch = async (url, init) => {
      assert.equal(init.redirect, 'error');
      if (init.method === 'GET') {
        getCalls += 1;
        if (getCalls === 1) {
          throw new Error('ECONNRESET while talking with sk_test_secret');
        }
        if (getCalls === 2) {
          return new Response(JSON.stringify({ status: 429, title: 'Too Many Requests' }), {
            status: 429,
            headers: { 'Retry-After': '2' },
          });
        }
        return new Response(JSON.stringify({ server_time: 1700000009 }), { status: 200 });
      }
      postCalls += 1;
      return new Response(JSON.stringify({ status: 503, title: 'Unavailable', code: 'unavailable' }), {
        status: 503,
      });
    };

    const client = new PaymosClient({
      apiKey: 'pk_test_key',
      apiSecret: 'sk_test_secret',
      maxRetries: 2,
      fetch: fakeFetch,
      sleep: async (ms) => {
        delays.push(ms);
      },
    });

    const res = await client.getTime();
    assert.equal(res.server_time, 1700000009);
    assert.equal(getCalls, 3);
    assert.deepEqual(delays, [150, 2000]);

    // POST must NOT retry on 503 (or 429)
    await assert.rejects(
      () =>
        client.createInvoice({
          project_id: 'prj_1',
          amount: '10.00',
          currency: 'USD',
          external_order_id: 'ord-no-retry',
        }),
      (err) => err instanceof PaymosApiError && err.status === 503,
    );
    assert.equal(postCalls, 1);

    // Strict RFC 9110 Retry-After parsing bounds (MEDIUM-3)
    assert.equal(parseRetryAfterMs('5', 1000, 30_000), 5000);
    assert.equal(parseRetryAfterMs('0000005', 1000, 30_000), 5000);
    assert.equal(parseRetryAfterMs('000', 1000, 30_000), 0);
    assert.equal(parseRetryAfterMs(' \t5\t ', 1000, 30_000), 5000);
    assert.equal(parseRetryAfterMs('1000000', 1000, 30_000), 30_000);
    assert.equal(parseRetryAfterMs('99999999999999999', 1000, 30_000), 30_000);
    assert.equal(parseRetryAfterMs('\v5', 1000, 30_000), null);
    assert.equal(parseRetryAfterMs('\u00a05', 1000, 30_000), null);
    assert.equal(parseRetryAfterMs('invalid\r\n', 1000, 30_000), null);
    const futureDate = new Date(1700000010 * 1000).toUTCString();
    assert.equal(parseRetryAfterMs(futureDate, 1700000000 * 1000, 30_000), 10_000);
    assert.equal(parseRetryAfterMs('2026-12-19T00:00:00Z', 1000, 30_000), null);
    assert.equal(parseRetryAfterMs('Sun, 31 Feb 2026 00:00:00 GMT', 1000, 30_000), null);
    assert.equal(parseRetryAfterMs('Mon, 21 Oct 2015 07:28:00 GMT', 1000, 30_000), null);
  });

  it('refuses redirects, enforces <= 2 MiB response read cap, redacts transport errors, and supports Node http fallback', async () => {
    assert.equal(DEFAULT_MAX_RESPONSE_BYTES, 2 * 1024 * 1024);

    // Redirect refused
    const redirectClient = new PaymosClient({
      apiKey: 'pk_test_key',
      apiSecret: 'sk_test_secret',
      maxRetries: 0,
      fetch: async () => new Response('', { status: 302, headers: { Location: 'https://evil.example' } }),
    });
    await assert.rejects(
      () => redirectClient.getTime(),
      (err) => err instanceof PaymosError && /redirect/i.test(err.message),
    );

    // Transport error secret redaction
    const leakClient = new PaymosClient({
      apiKey: 'pk_test_key',
      apiSecret: 'sk_test_secret',
      maxRetries: 0,
      fetch: async () => {
        throw new Error('Upstream failed with sk_test_secret and pk_test_key');
      },
    });
    await assert.rejects(
      () => leakClient.getTime(),
      (err) =>
        err instanceof PaymosError &&
        !err.message.includes('sk_test_secret') &&
        !err.message.includes('pk_test_key'),
    );

    // Bounded response cap + real Node http fallback (when globalThis.fetch is absent on Meteor 2.16)
    await withMockServer(
      (req, res) => {
        if (req.url === '/v1/oversized') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ pad: 'x'.repeat(2048) }));
          return;
        }
        if (req.url === '/v1/redirect') {
          res.writeHead(307, { Location: 'https://evil.example' });
          res.end();
          return;
        }
        if (req.url === '/v1/slow') {
          setTimeout(() => {
            if (!res.destroyed) {
              res.writeHead(200, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ server_time: 1700000999 }));
            }
          }, 400);
          return;
        }
        if (req.url === '/v1/aborted') {
          res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': '500' });
          res.write('{"partial":');
          req.socket.destroy();
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ server_time: 1700000123 }));
      },
      async (baseUrl) => {
        // Test streaming byte cap with Fetch
        const cappedClient = new PaymosClient({
          apiKey: 'pk_test_key',
          apiSecret: 'sk_test_secret',
          baseUrl,
          allowLoopbackHttp: true,
          maxResponseBytes: 512,
          maxRetries: 0,
        });
        await assert.rejects(
          () => cappedClient.request('GET', '/v1/oversized'),
          (err) => err instanceof PaymosError && /maxResponseBytes/i.test(err.message),
        );

        // Test Meteor 2.16 / Node 14 compatibility: NO global fetch, NO global AbortController, NO global Headers (HIGH-1 & LOW-4)
        const originalFetch = globalThis.fetch;
        const originalAbortController = globalThis.AbortController;
        const originalHeaders = globalThis.Headers;
        globalThis.fetch = undefined;
        globalThis.AbortController = undefined;
        globalThis.Headers = undefined;
        try {
          const legacyClient = new PaymosClient({
            apiKey: 'pk_test_key',
            apiSecret: 'sk_test_secret',
            baseUrl,
            allowLoopbackHttp: true,
            maxResponseBytes: 512,
            timeoutMs: 80,
            maxRetries: 0,
          });
          const t = await legacyClient.getTime();
          assert.equal(t.server_time, 1700000123);

          await assert.rejects(
            () => legacyClient.request('GET', '/v1/redirect'),
            (err) => err instanceof PaymosError && /redirect/i.test(err.message),
          );
          await assert.rejects(
            () => legacyClient.request('GET', '/v1/oversized'),
            (err) => err instanceof PaymosError && /maxResponseBytes/i.test(err.message),
          );
          await assert.rejects(
            () => legacyClient.request('GET', '/v1/slow'),
            (err) => err instanceof PaymosError && /timed out/i.test(err.message),
          );
          await assert.rejects(
            () => legacyClient.request('GET', '/v1/aborted'),
            (err) => err instanceof PaymosError,
          );

          // Pre-aborted signal on both PaymosClient and direct nodeHttpTransport destroys req cleanly with req.on('error') attached (Round-2 LOW-1)
          const preAbortedSignal = { aborted: true, reason: Object.assign(new Error('Aborted'), { name: 'AbortError' }) };
          await assert.rejects(
            () => legacyClient.request('GET', '/v1/time', { signal: preAbortedSignal }),
            (err) => err instanceof Error && err.name === 'AbortError',
          );
          await assert.rejects(
            () =>
              nodeHttpTransport(
                `${baseUrl}/v1/time`,
                { method: 'GET', headers: {}, signal: preAbortedSignal },
                512,
                [],
              ),
            (err) => err instanceof Error && err.name === 'AbortError',
          );

          // Custom fetch also works without global Headers or global AbortController
          const customFetchClient = new PaymosClient({
            apiKey: 'pk_test_key',
            apiSecret: 'sk_test_secret',
            maxRetries: 0,
            fetch: async (_u, init) => {
              assert.equal(typeof init.headers, 'object');
              assert.ok(init.headers.Authorization.startsWith('HMAC-SHA256 pk_test_key:'));
              return {
                status: 200,
                ok: true,
                type: 'basic',
                redirected: false,
                headers: { get: () => null },
                arrayBuffer: async () => Buffer.from('{"server_time":1700000456}'),
              };
            },
          });
          const cfRes = await customFetchClient.getTime();
          assert.equal(cfRes.server_time, 1700000456);
        } finally {
          globalThis.fetch = originalFetch;
          globalThis.AbortController = originalAbortController;
          globalThis.Headers = originalHeaders;
        }
      },
    );
  });
});
