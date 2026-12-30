import { Tinytest } from 'meteor/tinytest';
import {
  FIAT_MINOR_UNITS,
  PAYMOS_API_ORIGIN,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_DEPOSIT_ONLY_NETWORKS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_INVOICE_STATUSES,
  PAYMOS_STABLECOINS,
  PAYMOS_WEBHOOK_EVENTS,
  PAYMOS_WITHDRAWAL_NETWORKS,
  PaymosClient,
  STRICT_DECIMAL_PATTERN,
  createMeteorWebhookMiddleware,
  createProblemDetails,
  isSafeCheckoutUrl,
  maskKey,
  parseProblemDetails,
  parseWebhookHeader,
  redactSecrets,
  signRequest,
  verifyWebhookSignature,
} from 'meteor/paymoslabs:paymos';

Tinytest.add('paymoslabs:paymos - canonical catalog counts and separation', (test) => {
  test.equal(PAYMOS_API_ORIGIN, 'https://api.paymos.io');
  test.equal(PAYMOS_STABLECOINS.length, 4);
  test.equal(PAYMOS_GOLD_BACKED_ASSETS.length, 1);
  test.equal(PAYMOS_STABLECOINS.includes('XAUT'), false);
  test.equal(PAYMOS_GOLD_BACKED_ASSETS[0], 'XAUT');
  test.equal(PAYMOS_DEPOSIT_NETWORKS.length, 13);
  test.equal(PAYMOS_WITHDRAWAL_NETWORKS.length, 11);
  test.equal(PAYMOS_DEPOSIT_ONLY_NETWORKS.length, 2);
  test.equal(PAYMOS_FIAT_CURRENCIES.length, 45);
  test.equal(FIAT_MINOR_UNITS.JPY, 0);
  test.equal(FIAT_MINOR_UNITS.BHD, 3);
  test.equal(FIAT_MINOR_UNITS.USD, 2);
  test.equal(PAYMOS_INVOICE_STATUSES.length, 9);
  test.equal(PAYMOS_WEBHOOK_EVENTS.length, 18);
  test.equal(STRICT_DECIMAL_PATTERN.test('10.00'), true);
  test.equal(STRICT_DECIMAL_PATTERN.test('010.00'), false);
});

Tinytest.add('paymoslabs:paymos - canonical request signing conformance vectors', (test) => {
  const postVec = signRequest({
    apiKey: 'pk_test_key',
    apiSecret: 'sk_test_secret',
    timestamp: '1700000000',
    method: 'POST',
    path: '/v1/invoices',
    query: '',
    body: '{"amount":"10.00"}',
  });
  test.equal(postVec.signature, 'AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=');
  test.equal(
    postVec.authorization,
    'HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=',
  );

  const emptyPostVec = signRequest({
    apiKey: 'pk_test_key',
    apiSecret: 'sk_test_secret',
    timestamp: '1700000000',
    method: 'POST',
    path: '/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel',
    query: '',
    body: '',
  });
  test.equal(emptyPostVec.bodyHash, '');
  test.equal(emptyPostVec.signature, '3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=');

  const getQueryVec = signRequest({
    apiKey: 'pk_test_key',
    apiSecret: 'sk_test_secret',
    timestamp: '1700000000',
    method: 'GET',
    path: '/v1/invoices',
    query: '?limit=50&project_id=prj%2Fa&status=paid&status=paid_over',
    body: '',
  });
  test.equal(getQueryVec.signature, 'O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=');
});

Tinytest.add('paymoslabs:paymos - canonical webhook verification and tampered rejection', (test) => {
  const header =
    't=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b';
  const rawBody =
    '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}';

  const parsed = parseWebhookHeader(header);
  test.isNotNull(parsed);
  test.equal(parsed.timestamp, 1700000000);
  test.equal(parsed.signatures.length, 2);

  const ok = verifyWebhookSignature({
    secret: 'whsec_test_secret',
    signatureHeader: header,
    rawBody,
    nowSeconds: 1700000000,
    toleranceSeconds: 300,
  });
  test.equal(ok.valid, true);
  test.equal(ok.matchedIndex, 1);

  const tampered = verifyWebhookSignature({
    secret: 'whsec_test_secret',
    signatureHeader: header,
    rawBody: rawBody.replace('inv_123', 'inv_999'),
    nowSeconds: 1700000000,
    toleranceSeconds: 300,
  });
  test.equal(tampered.valid, false);
  test.equal(tampered.reason, 'signature_mismatch');
});

Tinytest.add('paymoslabs:paymos - checkout URL, redaction, ProblemDetails, client & middleware', (test) => {
  test.equal(isSafeCheckoutUrl('https://checkout.paymos.io/invoice/inv_orders_test_123'), true);
  test.equal(isSafeCheckoutUrl('https://pay.paymos.io/i/inv_Park_test_42'), true);
  test.equal(isSafeCheckoutUrl('https://checkout.paymos.io/invoice/inv_1_sk_test_leak'), false);

  test.equal(
    redactSecrets('HMAC-SHA256 pk_test_key:AS+[REDACTED]wak='),
    'HMAC-SHA256 [REDACTED]',
  );
  test.equal(maskKey('pk_test_abc123'), 'pk_test_****');
  test.equal(maskKey('pk_test_\x1b[31m'), '****');

  const prob = createProblemDetails({
    status: 400,
    code: 'validation_failed',
    title: 'Bad Request',
    detail: 'Invalid field.',
  });
  test.equal(prob.type, 'https://paymos.io/docs/errors/codes#validation_failed');
  test.isNotNull(parseProblemDetails(JSON.stringify(prob)));

  const client = new PaymosClient({
    apiKey: 'pk_test_key',
    apiSecret: 'sk_test_secret',
  });
  test.equal(client.baseUrl, 'https://api.paymos.io');

  const middleware = createMeteorWebhookMiddleware({
    secret: 'whsec_test_secret',
  });
  test.equal(typeof middleware, 'function');

  // Strict boolean is_test fixture aligned with explicit whsec_test_ secret prefix
  const testPayload =
    '{"event_id":"evt_tiny_test","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_tiny_1","is_test":true}}';
  const parsedTiny = JSON.parse(testPayload);
  test.equal(parsedTiny.data.is_test, true);
});
