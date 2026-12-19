import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  PAYMOS_API_ORIGIN,
  PAYMOS_TIMESTAMP_HEADER,
  buildCanonicalQuery,
  computeBodyHash,
  isSafeCheckoutUrl,
  parseProblemDetails,
  parseWebhookHeader,
  signRequest,
  verifyAndParseWebhook,
  verifyWebhookSignature,
} from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const contractPath = path.join(__dirname, 'fixtures', 'contract.json');
const contract = JSON.parse(fs.readFileSync(contractPath, 'utf8'));

function getByPath(obj, segments) {
  let cur = obj;
  for (const key of segments) {
    assert.ok(cur !== null && typeof cur === 'object', `Expected object at ${key}`);
    cur = cur[key];
  }
  return cur;
}

describe('Paymos SDK Conformance Contract (20/20 pinned vectors)', () => {
  it('matches contract base_url and canonical post_signing vector (#1)', () => {
    assert.equal(PAYMOS_API_ORIGIN, contract.base_url);
    const vec = contract.vectors.post_signing;
    const signed = signRequest({
      apiKey: vec.api_key,
      apiSecret: vec.api_secret,
      timestamp: vec.timestamp,
      method: vec.method,
      path: vec.path,
      query: vec.query,
      body: vec.body,
    });

    assert.equal(signed.bodyHash, vec.body_sha256);
    assert.equal(signed.signature, vec.signature);
    assert.equal(signed.authorization, vec.authorization);
    assert.equal(signed.headers.Authorization, vec.authorization);
    assert.equal(signed.headers[PAYMOS_TIMESTAMP_HEADER], vec.timestamp);
  });

  it('matches post_empty_body_signing vector (#2) with empty bodyHash (never sha256(""))', () => {
    const vec = contract.vectors.post_empty_body_signing;
    assert.equal(computeBodyHash(''), '');
    assert.equal(computeBodyHash(new Uint8Array(0)), '');
    assert.equal(computeBodyHash(undefined), '');

    const signed = signRequest({
      apiKey: vec.api_key,
      apiSecret: vec.api_secret,
      timestamp: vec.timestamp,
      method: vec.method,
      path: vec.path,
      query: vec.query,
      body: vec.body,
    });

    assert.equal(signed.bodyHash, '');
    assert.equal(signed.signature, vec.signature);
    assert.equal(signed.authorization, vec.authorization);
  });

  it('matches get_query_signing vector (#3) with raw query and RFC 3986 encode-before-sort builder', () => {
    const vec = contract.vectors.get_query_signing;
    const signedRaw = signRequest({
      apiKey: vec.api_key,
      apiSecret: vec.api_secret,
      timestamp: vec.timestamp,
      method: vec.method,
      path: vec.path,
      query: vec.query,
      body: vec.body,
    });
    assert.equal(signedRaw.signature, vec.signature);

    const builtQuery = buildCanonicalQuery({
      status: ['paid_over', 'paid'],
      project_id: 'prj/a',
      limit: 50,
    });
    assert.equal(builtQuery, vec.query);

    const signedBuilt = signRequest({
      apiKey: vec.api_key,
      apiSecret: vec.api_secret,
      timestamp: vec.timestamp,
      method: vec.method,
      path: vec.path,
      query: {
        status: ['paid_over', 'paid'],
        project_id: 'prj/a',
        limit: 50,
      },
      body: '',
    });
    assert.equal(signedBuilt.signature, vec.signature);
  });

  it('matches canonical webhook multi-v1 vector (#4) and rejects tampered body', () => {
    const vec = contract.vectors.webhook;
    const parsedHeader = parseWebhookHeader(vec.header);
    assert.ok(parsedHeader);
    assert.equal(parsedHeader.timestamp, vec.timestamp);
    assert.equal(parsedHeader.signatures.length, 2);
    assert.equal(parsedHeader.signatures[1], vec.signature);

    const verified = verifyWebhookSignature({
      secret: vec.secret,
      signatureHeader: vec.header,
      rawBody: vec.raw_body,
      nowSeconds: vec.now,
      toleranceSeconds: vec.tolerance_seconds,
    });
    assert.equal(verified.valid, true);
    assert.equal(verified.matchedIndex, 1);
    assert.equal(verified.evaluatedPairs, 2);

    const parsed = verifyAndParseWebhook({
      secret: vec.secret,
      signatureHeader: vec.header,
      rawBody: Buffer.from(vec.raw_body, 'utf8'),
      nowSeconds: vec.now,
      toleranceSeconds: vec.tolerance_seconds,
    });
    assert.equal(parsed.ok, true);
    assert.equal(parsed.event.event_id, 'evt_123');
    assert.equal(parsed.event.event_type, 'invoice.paid');

    const tampered = verifyWebhookSignature({
      secret: vec.secret,
      signatureHeader: vec.header,
      rawBody: vec.raw_body.replace('inv_123', 'inv_124'),
      nowSeconds: vec.now,
      toleranceSeconds: vec.tolerance_seconds,
    });
    assert.equal(tampered.valid, false);
    assert.equal(tampered.reason, 'signature_mismatch');
  });

  it('matches ALL 16/16 ton_webhooks vectors (#5..#20) and rejects tampered body for each', () => {
    const ton = contract.vectors.ton_webhooks;
    assert.equal(ton.vectors.length, 16);

    for (const vec of ton.vectors) {
      const result = verifyAndParseWebhook({
        secret: ton.secret,
        signatureHeader: vec.header,
        rawBody: vec.raw_body,
        nowSeconds: ton.now,
        toleranceSeconds: 300,
      });

      assert.equal(result.ok, true, `Expected vector '${vec.name}' to verify`);
      assert.equal(result.event.event_id, vec.event_id, `event_id mismatch on ${vec.name}`);
      assert.equal(result.event.event_type, vec.event_type, `event_type mismatch on ${vec.name}`);
      assert.equal(result.event.version, vec.version, `version mismatch on ${vec.name}`);

      for (const expectation of vec.expect) {
        const actual = getByPath(result.event.data, expectation.path);
        assert.deepEqual(
          actual,
          expectation.value,
          `Expected ${expectation.path.join('.')} on '${vec.name}' to equal ${expectation.value}`,
        );
      }

      // Tamper a single byte in the raw body and verify fail-closed rejection.
      const tamperedBody = vec.raw_body.replace('"10.50"', '"10.51"');
      assert.notEqual(tamperedBody, vec.raw_body);
      const tampered = verifyWebhookSignature({
        secret: ton.secret,
        signatureHeader: vec.header,
        rawBody: tamperedBody,
        nowSeconds: ton.now,
        toleranceSeconds: 300,
      });
      assert.equal(tampered.valid, false, `Expected tampered '${vec.name}' to fail`);
      assert.equal(tampered.reason, 'signature_mismatch');
    }
  });

  it('parses contract problem_details vectors and validates contract invoice payment_url fixtures', () => {
    const flat = parseProblemDetails(JSON.stringify(contract.vectors.problem_details.flat));
    assert.ok(flat);
    assert.equal(flat.status, 409);
    assert.equal(flat.code, 'conflict');
    assert.equal(flat.field, 'client_request_id');
    assert.equal(flat.type, 'about:blank');

    const multi = parseProblemDetails(JSON.stringify(contract.vectors.problem_details.multi));
    assert.ok(multi);
    assert.equal(multi.status, 400);
    assert.equal(multi.code, 'validation_failed');
    assert.equal(multi.errors.length, 1);
    assert.equal(multi.errors[0].field, 'address');

    for (const fixtureName of [
      'create_single_product',
      'create_multi_product',
      'legacy_without_products',
      'null_products',
    ]) {
      const paymentUrl = contract.vectors.invoices[fixtureName].response.payment_url;
      assert.equal(
        isSafeCheckoutUrl(paymentUrl),
        true,
        `Expected contract payment_url to be safe: ${paymentUrl}`,
      );
    }
  });
});
