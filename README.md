# `paymoslabs:paymos` — Paymos Crypto Payment Gateway for Meteor

Official, zero-external-npm-dependency [Meteor](https://www.meteor.com/) Atmosphere server package for the [Paymos](https://paymos.io) custodial crypto payment gateway.

- **Meteor 2.16 & 3.0+ ready** (`api.versionsFrom(['2.16', '3.0'])`, server-only bundle — credentials never ship to Meteor clients).
- **Zero external npm dependencies** (`Npm.depends` is unused) — built exclusively on Node.js built-ins (`crypto`, `http`, `https`, and `fetch`).
- **Canonical Merchant API v1 client** (`PaymosClient`) using `Authorization: HMAC-SHA256 {api_key}:{base64}` and `X-Request-Timestamp` over a single API host (`https://api.paymos.io`) for both Sandbox (`pk_test_*` / `rk_test_*`) and Production (`pk_live_*` / `rk_live_*`).
- **Drop-in `WebApp.connectHandlers` webhook middleware** (`createMeteorWebhookMiddleware`) with streaming 1 MiB body bounds, constant-time `X-Webhook-Signature` HMAC-SHA256 verification across rotated secrets, and strict RFC 9457 `application/problem+json` error responses.
- **Pinned SDK conformance:** verified against all 20/20 signing and webhook conformance vectors (including all 16 TON raw & friendly address vectors and tampered-body rejection).

## Installation

```bash
meteor add paymoslabs:paymos
```

Store your Paymos keys strictly under `settings.json` -> `private` (never `public`):

```json
{
  "private": {
    "paymos": {
      "apiKey": "pk_test_your_payment_key",
      "apiSecret": "sk_test_your_payment_secret",
      "payoutApiKey": "rk_test_your_payout_key",
      "payoutApiSecret": "sk_test_your_payout_secret",
      "webhookSecret": "whsec_your_webhook_secret",
      "previousWebhookSecret": ""
    }
  }
}
```

## Quick Start

### 1. Create Invoices & Manage Payments in Meteor Methods

```js
import { Meteor } from 'meteor/meteor';
import {
  PaymosClient,
  isSafeCheckoutUrl,
} from 'meteor/paymoslabs:paymos';

const cfg = Meteor.settings.private.paymos;

const paymos = new PaymosClient({
  apiKey: cfg.apiKey,
  apiSecret: cfg.apiSecret,
  payoutApiKey: cfg.payoutApiKey,
  payoutApiSecret: cfg.payoutApiSecret,
});

Meteor.methods({
  async 'checkout.createPaymosInvoice'({ orderId, amount, currency }) {
    const invoice = await paymos.createInvoice({
      project_id: 'prj_your_project',
      amount,
      currency,
      external_order_id: orderId,
    });

    if (!isSafeCheckoutUrl(invoice.payment_url)) {
      throw new Meteor.Error('invalid-checkout-url', 'Unexpected checkout URL returned.');
    }

    return {
      invoiceId: invoice.invoice_id,
      status: invoice.status,
      paymentUrl: invoice.payment_url,
    };
  },
});
```

### 2. Verify Webhooks via `WebApp.connectHandlers`

Mount `createMeteorWebhookMiddleware` on your Meteor server so Paymos deliveries are verified over the exact raw request bytes before JSON parsing:

```js
import { Meteor } from 'meteor/meteor';
import { WebApp } from 'meteor/webapp';
import { createMeteorWebhookMiddleware } from 'meteor/paymoslabs:paymos';

const cfg = Meteor.settings.private.paymos;

WebApp.connectHandlers.use(
  '/paymos/webhook',
  createMeteorWebhookMiddleware({
    secret: cfg.webhookSecret,
    previousSecret: cfg.previousWebhookSecret || undefined,
    toleranceSeconds: 300,
    async onEvent(event) {
      switch (event.event_type) {
        case 'invoice.paid':
        case 'invoice.paid_over':
          // Mark order paid idempotently using event.event_id
          break;
        case 'payment_channel.deposit.confirmed':
          // Credit customer balance only on confirmed deposits
          break;
        case 'withdrawal.completed':
          // Reconcile payout or refund (when event.data.type === 'refund')
          break;
        default:
          break;
      }
    },
  }),
);
```

### 3. Standalone Offline Signing & Webhook Verification

```js
import {
  signRequest,
  verifyWebhookSignature,
  verifyAndParseWebhook,
  redactSecrets,
} from 'meteor/paymoslabs:paymos';

const signed = signRequest({
  apiKey: cfg.apiKey,
  apiSecret: cfg.apiSecret,
  method: 'POST',
  path: '/v1/invoices',
  body: JSON.stringify({ amount: '10.00' }),
});
// signed.headers -> { Authorization: 'HMAC-SHA256 pk_test_...:<base64>', 'X-Request-Timestamp': '...' }

const verification = verifyWebhookSignature({
  secret: cfg.webhookSecret,
  previousSecret: cfg.previousWebhookSecret,
  signatureHeader: req.headers['x-webhook-signature'],
  rawBody,
  toleranceSeconds: 300,
});
```

## API Coverage (`https://api.paymos.io`)

Both Sandbox and Production traffic uses `https://api.paymos.io`; the API key prefix selects the environment (`pk_test_*` / `rk_test_*` vs `pk_live_*` / `rk_live_*`).

| Resource | Methods on `PaymosClient` | Key Role |
| --- | --- | --- |
| System | `getTime()` (`GET /v1/time`) | Public or any key |
| Invoices | `createInvoice()`, `listInvoices()`, `getInvoice(id)`, `cancelInvoice(id, reason)`, `confirmInvoicePayment(id, input)`, `simulateInvoicePayment(id, stage)` | Payment (`pk_*`) |
| Payment Channels | `createPaymentChannel()`, `listPaymentChannels()`, `getPaymentChannel(id)`, `blockPaymentChannel(id)`, `unblockPaymentChannel(id)`, `listPaymentChannelDeposits()`, `getPaymentChannelDeposit(id)`, `simulatePaymentChannelDeposit(id, input)` | Payment (`pk_*`) |
| Refunds | `createRefund()`, `listRefunds()`, `getRefund(id)`, `simulateRefund(id, status)` | Payment (`pk_*`) |
| Withdrawals & Balances | `createWithdrawal()`, `listWithdrawals()`, `getWithdrawal(id)`, `cancelWithdrawal(id, reason)`, `simulateWithdrawalCompletion(id)`, `getBalances()` | Payout (`rk_*`) |

## Supported Assets, Networks, Currencies & Pricing

- **Custodial ledger model:** Paymos is a custodial crypto payment processor maintaining unified double-entry merchant balances per asset. No cards, no fiat/bank off-ramps, and no forced conversion.
- **Pricing:** `1.0%` standard incoming processing fee per settled transfer (configurable `0–100%` payer pass-through), reduced down to `0.3%` on request for high-volume merchants; `0%` Paymos withdrawal commission (disclosed subsidised network fee only).
- **Onboarding:** Self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up.
- **5 Supported Crypto Assets:**
  - **4 stablecoins** (2 invoice decimal places): `USDT`, `USDC`, `USD1`, `DAI`.
  - **1 gold-backed asset** (6 invoice decimal places): `XAUT` (tracked separately in `PAYMOS_GOLD_BACKED_ASSETS`).
- **13 Mainnet Deposit Networks / 11 Withdrawal Networks:**
  - Deposits (`PAYMOS_DEPOSIT_NETWORKS`): `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`.
  - Withdrawals (`PAYMOS_WITHDRAWAL_NETWORKS`): all except `NEAR` and `SUI`, which are deposit-only (`PAYMOS_DEPOSIT_ONLY_NETWORKS`).
- **45 ISO 4217 Fiat Invoicing Currencies (`FIAT_MINOR_UNITS`):**
  - `0` decimal places: `JPY`, `KRW`, `VND`, `CLP`.
  - `3` decimal places: `BHD`, `KWD`.
  - `2` decimal places: remaining 39 supported fiat currencies.

## Security Guarantees

- **Strict origin lock & redirect refusal:** `PaymosClient` enforces `https://api.paymos.io` by default (explicit `allowLoopbackHttp: true` is permitted only for local test mocks with non-live keys), sets `redirect: 'error'`, and caps response body reads at 2 MiB.
- **GET-only retries:** Retries apply strictly to `GET` requests on network errors, `5xx`, and `429` with bounded `Retry-After` handling and fresh request timestamps.
- **Constant-time webhook verification:** `verifyWebhookSignature` evaluates every `(secret, v1)` pair via `crypto.timingSafeEqual` with zero early exit, enforces `X-Webhook-Signature` exclusively, validates UTF-8 and replay bounds (`now > 0`, `0 < tolerance <= 86400`), caps headers at 4 KiB and bodies at 1 MiB, and supports `previousSecret` rotation.
- **Linear-time secret redaction:** `redactSecrets` runs in `O(N)` time across explicit secrets (raw, JSON-escaped, `%2F`/`%2f`, and base64 forms), `HMAC-SHA256` headers (including interleaved `[REDACTED]`), `t=...,v1=...` headers, bearer tokens, and Paymos credential prefixes.
- **RFC 9457 error envelopes:** `createMeteorWebhookMiddleware` responds with `application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and static safe messages with zero exception leakage.

## Running Tests

Run the standalone Node test suite (requires Node.js 20.19+ or 22+):

```bash
npm test
# or directly:
node --test tests/*.test.mjs
```

Run inside Meteor's `tinytest` runner:

```bash
meteor test-packages ./
```

## Documentation & Links

- [Paymos](https://paymos.io)
- [Documentation Overview](https://paymos.io/docs/overview)
- [Server SDKs](https://paymos.io/docs/server-sdks)
- [Webhooks Guide](https://paymos.io/docs/webhooks)
- [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing](https://paymos.io/docs/testing)
- [Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)
- [Pricing](https://paymos.io/pricing)
- [Privacy Policy](https://paymos.io/privacy)
- [Terms of Service](https://paymos.io/terms)

## License

MIT — Copyright (c) 2026 Paymos Labs.
