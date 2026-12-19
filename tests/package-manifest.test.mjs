import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

import * as paymos from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

describe('Meteor package.js manifest, catalog canon, and Tinytest suite', () => {
  it('validates package.js metadata, Meteor 2.16/3.0 compatibility, server-only entry, and zero Npm.depends', () => {
    const manifestSource = fs.readFileSync(path.join(rootDir, 'package.js'), 'utf8');
    let described = null;
    const useCalls = [];
    const testCalls = [];
    let npmDependsCalled = false;

    const createApiRecorder = (bucket) => ({
      versionsFrom(v) {
        bucket.push({ fn: 'versionsFrom', args: [v] });
      },
      use(deps) {
        bucket.push({ fn: 'use', args: [deps] });
      },
      mainModule(file, arch) {
        bucket.push({ fn: 'mainModule', args: [file, arch] });
      },
    });

    const sandbox = {
      Package: {
        describe(meta) {
          described = meta;
        },
        onUse(cb) {
          cb(createApiRecorder(useCalls));
        },
        onTest(cb) {
          cb(createApiRecorder(testCalls));
        },
      },
      Npm: {
        depends() {
          npmDependsCalled = true;
        },
      },
    };

    vm.runInNewContext(manifestSource, sandbox, { filename: 'package.js' });

    assert.equal(npmDependsCalled, false, 'Zero external Npm.depends allowed');
    assert.deepEqual(JSON.parse(JSON.stringify(described)), {
      name: 'paymoslabs:paymos',
      version: '1.0.0',
      summary: 'Paymos crypto payment gateway API client and webhook verifier for Meteor',
      git: 'https://github.com/Paymos-labs/meteor-paymos',
      documentation: 'README.md',
    });

    assert.deepEqual(JSON.parse(JSON.stringify(useCalls)), [
      { fn: 'versionsFrom', args: [['2.16', '3.0']] },
      { fn: 'use', args: ['ecmascript'] },
      { fn: 'mainModule', args: ['src/index.js', 'server'] },
    ]);
    assert.deepEqual(JSON.parse(JSON.stringify(testCalls)), [
      { fn: 'versionsFrom', args: [['2.16', '3.0']] },
      { fn: 'use', args: [['ecmascript', 'tinytest', 'paymoslabs:paymos']] },
      { fn: 'mainModule', args: ['tests/meteor-tinytest.js', 'server'] },
    ]);

    assert.equal(fs.existsSync(path.join(rootDir, 'src/index.js')), true);
    assert.equal(fs.existsSync(path.join(rootDir, 'tests/meteor-tinytest.js')), true);
    assert.equal(fs.existsSync(path.join(rootDir, 'README.md')), true);

    // Ensure root package.json does not set "type": "module" (so Meteor package.js stays CJS-safe).
    const pkgJson = JSON.parse(fs.readFileSync(path.join(rootDir, 'package.json'), 'utf8'));
    assert.equal(pkgJson.type, undefined);
    assert.equal(pkgJson.dependencies, undefined);
    assert.equal(pkgJson.devDependencies, undefined);
  });

  it('freezes exact Paymos catalog invariants (4 stablecoins != XAUT, 13/11 networks, 45 fiats, 9 statuses, 18 events)', () => {
    assert.equal(Object.isFrozen(paymos.PAYMOS_STABLECOINS), true);
    assert.equal(Object.isFrozen(paymos.PAYMOS_GOLD_BACKED_ASSETS), true);
    assert.equal(Object.isFrozen(paymos.PAYMOS_DEPOSIT_NETWORKS), true);
    assert.equal(Object.isFrozen(paymos.PAYMOS_WITHDRAWAL_NETWORKS), true);
    assert.equal(Object.isFrozen(paymos.FIAT_MINOR_UNITS), true);

    const goldAsset = 'XAUT';
    assert.deepEqual(paymos.PAYMOS_STABLECOINS, ['USDT', 'USDC', 'USD1', 'DAI']);
    assert.deepEqual(paymos.PAYMOS_GOLD_BACKED_ASSETS, [goldAsset]);
    assert.equal(paymos.isPaymosStablecoin(goldAsset), false);
    assert.equal(paymos.isPaymosGoldBackedAsset(goldAsset), true);
    assert.equal(paymos.getCryptoInvoiceDecimals('USDT'), 2);
    assert.equal(paymos.getCryptoInvoiceDecimals(goldAsset), 6);

    assert.equal(paymos.PAYMOS_DEPOSIT_NETWORKS.length, 13);
    assert.equal(paymos.PAYMOS_WITHDRAWAL_NETWORKS.length, 11);
    assert.deepEqual(paymos.PAYMOS_DEPOSIT_ONLY_NETWORKS, ['NEAR', 'SUI']);
    assert.equal(paymos.isPaymosWithdrawalNetwork('NEAR'), false);
    assert.equal(paymos.isPaymosWithdrawalNetwork('SUI'), false);
    assert.equal(paymos.isPaymosDepositNetwork('TRC20'), true);
    assert.equal(paymos.isPaymosDepositNetwork('PLASMA'), true);

    assert.equal(paymos.PAYMOS_FIAT_CURRENCIES.length, 45);
    const zeroDp = paymos.PAYMOS_FIAT_CURRENCIES.filter((c) => paymos.FIAT_MINOR_UNITS[c] === 0).sort();
    const threeDp = paymos.PAYMOS_FIAT_CURRENCIES.filter((c) => paymos.FIAT_MINOR_UNITS[c] === 3).sort();
    const twoDp = paymos.PAYMOS_FIAT_CURRENCIES.filter((c) => paymos.FIAT_MINOR_UNITS[c] === 2);
    assert.deepEqual(zeroDp, ['CLP', 'JPY', 'KRW', 'VND']);
    assert.deepEqual(threeDp, ['BHD', 'KWD']);
    assert.equal(twoDp.length, 39);

    assert.equal(paymos.PAYMOS_INVOICE_STATUSES.length, 9);
    assert.equal(paymos.PAYMOS_WEBHOOK_EVENTS.length, 18);

    assert.equal(paymos.STRICT_DECIMAL_PATTERN.test('0.01'), true);
    assert.equal(paymos.STRICT_DECIMAL_PATTERN.test('100.00'), true);
    assert.equal(paymos.STRICT_DECIMAL_PATTERN.test('010.00'), false);
    assert.equal(paymos.validateAmountForCurrency('1000', 'JPY').valid, true);
    assert.equal(paymos.validateAmountForCurrency('1000.5', 'JPY').valid, false);
    assert.equal(paymos.validateAmountForCurrency('10.123', 'KWD').valid, true);
    assert.equal(paymos.validateAmountForCurrency('10.1234', 'KWD').valid, false);
    assert.equal(paymos.validateAmountForCurrency('0.123456', 'XAUT').valid, true);
  });

  it('executes tests/meteor-tinytest.js cleanly under a Tinytest shim', () => {
    const rawSource = fs.readFileSync(path.join(rootDir, 'tests/meteor-tinytest.js'), 'utf8');
    // Rewrite Meteor virtual package imports to injected local variables for offline verification.
    const body = rawSource
      .replace(/^import\s+\{\s*Tinytest\s*\}\s+from\s+['"]meteor\/tinytest['"];\s*/m, '')
      .replace(
        /^import\s+\{([\s\S]*?)\}\s+from\s+['"]meteor\/paymoslabs:paymos['"];\s*/m,
        'const {$1} = __paymos__;\n',
      );

    const registered = [];
    const Tinytest = {
      add(name, fn) {
        registered.push({ name, fn });
      },
    };

    const runner = new Function('Tinytest', '__paymos__', body);
    runner(Tinytest, paymos);

    assert.ok(registered.length >= 4, 'Expected Tinytest cases to register');
    const tinyAssert = {
      equal(a, b) {
        assert.equal(a, b);
      },
      isNotNull(v) {
        assert.notEqual(v, null);
        assert.notEqual(v, undefined);
      },
    };
    for (const tc of registered) {
      tc.fn(tinyAssert);
    }
  });
});
