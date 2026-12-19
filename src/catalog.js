/**
 * Canonical Paymos catalogs, constants, and validation helpers for Meteor (`paymoslabs:paymos`).
 *
 * Strictly separates the 4 supported stablecoins (`USDT`, `USDC`, `USD1`, `DAI`; 2 invoice decimals)
 * from gold-backed `XAUT` (6 invoice decimals), distinguishes the 13 deposit networks from the
 * 11 withdrawal networks (`NEAR` and `SUI` are deposit-only), and pins the exact 45 ISO 4217
 * fiat invoicing currencies, 9 invoice statuses, and 18 webhook event types.
 */

export const PACKAGE_NAME = 'paymoslabs:paymos';
export const PACKAGE_VERSION = '1.0.0';
export const PAYMOS_USER_AGENT = `paymos-meteor/${PACKAGE_VERSION}`;

/** Single shared Paymos Merchant API origin for both Production and Sandbox keys. */
export const PAYMOS_API_ORIGIN = 'https://api.paymos.io';

/** Canonical hosted checkout origins. */
export const PAYMOS_CHECKOUT_ORIGIN = 'https://checkout.paymos.io';
export const PAYMOS_SHORT_CHECKOUT_ORIGIN = 'https://pay.paymos.io';

/** Official Paymos Merchant Dashboard origin. */
export const PAYMOS_APP_ORIGIN = 'https://app.paymos.io';

/** Base URI for RFC 9457 ProblemDetails `type` links. */
export const PAYMOS_PROBLEM_TYPE_BASE = 'https://paymos.io/docs/errors/codes#';

/** Canonical wire headers and auth scheme. */
export const PAYMOS_AUTH_SCHEME = 'HMAC-SHA256';
export const PAYMOS_TIMESTAMP_HEADER = 'X-Request-Timestamp';
export const PAYMOS_WEBHOOK_SIGNATURE_HEADER = 'X-Webhook-Signature';

/** Strict positive/non-negative decimal string pattern (rejects leading zeros like "010.00"). */
export const STRICT_DECIMAL_PATTERN = /^(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?$/;

/** Exact 4 supported Paymos stablecoins (2 invoice decimal places). */
export const PAYMOS_STABLECOINS = Object.freeze(['USDT', 'USDC', 'USD1', 'DAI']);

/** Exact 1 supported gold-backed asset (6 invoice decimal places; separate from stablecoins). */
export const PAYMOS_GOLD_BACKED_ASSETS = Object.freeze(['XAUT']);

/** All 5 accepted Paymos settlement crypto assets (4 stablecoins + gold-backed XAUT). */
export const PAYMOS_CRYPTO_ASSETS = Object.freeze([
  ...PAYMOS_STABLECOINS,
  ...PAYMOS_GOLD_BACKED_ASSETS,
]);

/** Canonical invoice decimal precision for each supported crypto asset. */
export const CRYPTO_INVOICE_DECIMALS = Object.freeze({
  USDT: 2,
  USDC: 2,
  USD1: 2,
  DAI: 2,
  XAUT: 6,
});

/** Asset metadata strictly separating stablecoins from gold-backed XAUT. */
export const CRYPTO_ASSET_INFO = Object.freeze({
  USDT: Object.freeze({
    code: 'USDT',
    name: 'Tether USD',
    category: 'stablecoin',
    invoiceDecimals: 2,
  }),
  USDC: Object.freeze({
    code: 'USDC',
    name: 'USD Coin',
    category: 'stablecoin',
    invoiceDecimals: 2,
  }),
  USD1: Object.freeze({
    code: 'USD1',
    name: 'World Liberty USD1',
    category: 'stablecoin',
    invoiceDecimals: 2,
  }),
  DAI: Object.freeze({
    code: 'DAI',
    name: 'Dai',
    category: 'stablecoin',
    invoiceDecimals: 2,
  }),
  XAUT: Object.freeze({
    code: 'XAUT',
    name: 'Tether Gold',
    category: 'gold_backed',
    invoiceDecimals: 6,
  }),
});

/** Exact 13 mainnet deposit networks (canonical API wire codes; Tron uses TRC20). */
export const PAYMOS_DEPOSIT_NETWORKS = Object.freeze([
  'TRC20',
  'ERC20',
  'BEP20',
  'POLYGON',
  'ARBITRUM',
  'OPTIMISM',
  'BASE',
  'TON',
  'AVAX',
  'SOL',
  'NEAR',
  'SUI',
  'PLASMA',
]);

/** Exact 11 mainnet withdrawal networks (`NEAR` and `SUI` are deposit-only). */
export const PAYMOS_WITHDRAWAL_NETWORKS = Object.freeze([
  'TRC20',
  'ERC20',
  'BEP20',
  'POLYGON',
  'ARBITRUM',
  'OPTIMISM',
  'BASE',
  'TON',
  'AVAX',
  'SOL',
  'PLASMA',
]);

/** Networks supported for deposits only (withdrawals are rejected). */
export const PAYMOS_DEPOSIT_ONLY_NETWORKS = Object.freeze(['NEAR', 'SUI']);

/** Canonical metadata per mainnet network. */
export const NETWORK_METADATA = Object.freeze({
  TRC20: Object.freeze({
    code: 'TRC20',
    label: 'Tron (TRC20)',
    withdrawalsSupported: true,
    assets: Object.freeze(['USDT']),
  }),
  ERC20: Object.freeze({
    code: 'ERC20',
    label: 'Ethereum (ERC20)',
    withdrawalsSupported: true,
    assets: Object.freeze(['USDT', 'USDC', 'USD1', 'DAI', 'XAUT']),
  }),
  BEP20: Object.freeze({
    code: 'BEP20',
    label: 'BNB Smart Chain (BEP20)',
    withdrawalsSupported: true,
    assets: Object.freeze(['USDT', 'USDC']),
  }),
  POLYGON: Object.freeze({
    code: 'POLYGON',
    label: 'Polygon',
    withdrawalsSupported: true,
    assets: Object.freeze(['USDT', 'USDC']),
  }),
  ARBITRUM: Object.freeze({
    code: 'ARBITRUM',
    label: 'Arbitrum',
    withdrawalsSupported: true,
    assets: Object.freeze(['USDT', 'USDC']),
  }),
  OPTIMISM: Object.freeze({
    code: 'OPTIMISM',
    label: 'Optimism',
    withdrawalsSupported: true,
    assets: Object.freeze(['USDT', 'USDC']),
  }),
  BASE: Object.freeze({
    code: 'BASE',
    label: 'Base',
    withdrawalsSupported: true,
    assets: Object.freeze(['USDC']),
  }),
  TON: Object.freeze({
    code: 'TON',
    label: 'TON',
    withdrawalsSupported: true,
    assets: Object.freeze(['USDT']),
  }),
  AVAX: Object.freeze({
    code: 'AVAX',
    label: 'Avalanche',
    withdrawalsSupported: true,
    assets: Object.freeze(['USDT', 'USDC']),
  }),
  SOL: Object.freeze({
    code: 'SOL',
    label: 'Solana',
    withdrawalsSupported: true,
    assets: Object.freeze(['USDT', 'USDC', 'USD1']),
  }),
  NEAR: Object.freeze({
    code: 'NEAR',
    label: 'NEAR (deposits only)',
    withdrawalsSupported: false,
    assets: Object.freeze(['USDT', 'USDC']),
  }),
  SUI: Object.freeze({
    code: 'SUI',
    label: 'Sui (deposits only)',
    withdrawalsSupported: false,
    assets: Object.freeze(['USDC']),
  }),
  PLASMA: Object.freeze({
    code: 'PLASMA',
    label: 'Plasma',
    withdrawalsSupported: true,
    assets: Object.freeze(['USDT']),
  }),
});

/**
 * Exact 45 ISO 4217 fiat invoicing currencies mapped to minor-unit precision:
 * - 0 decimals (4): JPY, KRW, VND, CLP
 * - 3 decimals (2): BHD, KWD
 * - 2 decimals (39): all remaining supported fiat currencies
 */
export const FIAT_MINOR_UNITS = Object.freeze({
  USD: 2,
  EUR: 2,
  GBP: 2,
  CHF: 2,
  CAD: 2,
  AUD: 2,
  NZD: 2,
  JPY: 0,
  PLN: 2,
  CZK: 2,
  DKK: 2,
  SEK: 2,
  NOK: 2,
  HUF: 2,
  RUB: 2,
  UAH: 2,
  GEL: 2,
  CNY: 2,
  HKD: 2,
  KRW: 0,
  INR: 2,
  IDR: 2,
  MYR: 2,
  PHP: 2,
  THB: 2,
  VND: 0,
  PKR: 2,
  SGD: 2,
  BRL: 2,
  MXN: 2,
  ARS: 2,
  CLP: 0,
  TRY: 2,
  AED: 2,
  ILS: 2,
  NGN: 2,
  ZAR: 2,
  BDT: 2,
  BHD: 3,
  BMD: 2,
  KWD: 3,
  LKR: 2,
  MMK: 2,
  SAR: 2,
  TWD: 2,
});

/** Exact 45 ISO 4217 fiat invoicing currency codes. */
export const PAYMOS_FIAT_CURRENCIES = Object.freeze(Object.keys(FIAT_MINOR_UNITS));

/** All 50 supported invoice pricing currencies (45 fiat + 5 crypto assets). */
export const PAYMOS_CURRENCIES = Object.freeze([
  ...PAYMOS_FIAT_CURRENCIES,
  ...PAYMOS_CRYPTO_ASSETS,
]);

/** Exact 9 canonical Paymos `InvoiceStatus` wire values. */
export const PAYMOS_INVOICE_STATUSES = Object.freeze([
  'awaiting_client',
  'awaiting_payment',
  'confirming',
  'underpaid_waiting',
  'paid',
  'paid_over',
  'underpaid',
  'expired',
  'cancelled',
]);

/** Terminal invoice statuses (5). */
export const PAYMOS_TERMINAL_INVOICE_STATUSES = Object.freeze([
  'paid',
  'paid_over',
  'underpaid',
  'expired',
  'cancelled',
]);

/** Canonical withdrawal statuses (7). */
export const PAYMOS_WITHDRAWAL_STATUSES = Object.freeze([
  'created',
  'pending_review',
  'signed',
  'cancelling',
  'completed',
  'failed',
  'cancelled',
]);

/** Invoice webhook event types (9). */
export const PAYMOS_INVOICE_WEBHOOK_EVENTS = Object.freeze([
  'invoice.awaiting_payment',
  'invoice.confirming',
  'invoice.underpaid_waiting',
  'invoice.paid',
  'invoice.paid_over',
  'invoice.underpaid',
  'invoice.expired',
  'invoice.cancelled',
  'invoice.paid_late',
]);

/** Withdrawal webhook event types (6; also emitted for refunds where `data.type === 'refund'`). */
export const PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS = Object.freeze([
  'withdrawal.created',
  'withdrawal.processing',
  'withdrawal.completed',
  'withdrawal.failed',
  'withdrawal.cancelled',
  'withdrawal.completion_rewound',
]);

/** Payment channel deposit webhook event types (3). */
export const PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS = Object.freeze([
  'payment_channel.deposit.confirming',
  'payment_channel.deposit.reorged',
  'payment_channel.deposit.confirmed',
]);

/** Exact 18 canonical Paymos `WebhookEventType` wire values. */
export const PAYMOS_WEBHOOK_EVENTS = Object.freeze([
  ...PAYMOS_INVOICE_WEBHOOK_EVENTS,
  ...PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS,
  ...PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS,
]);

/** Canonical HTTP status to SDK error category mapping. */
export const PAYMOS_HTTP_ERROR_CATEGORIES = Object.freeze({
  400: 'validation',
  401: 'authentication',
  403: 'permission',
  404: 'not_found',
  409: 'conflict',
  410: 'gone',
  429: 'rate_limit',
  500: 'server',
  503: 'unavailable',
});

/** Canonical Paymos fee truths (custodial double-entry processor). */
export const PAYMOS_FEES = Object.freeze({
  incomingStandardPercent: '1.0',
  incomingHighVolumeMinPercent: '0.3',
  withdrawalPaymosCommission: '0',
  payerPassThroughMinPercent: 0,
  payerPassThroughMaxPercent: 100,
});

const STABLECOIN_SET = new Set(PAYMOS_STABLECOINS);
const GOLD_BACKED_SET = new Set(PAYMOS_GOLD_BACKED_ASSETS);
const CRYPTO_ASSET_SET = new Set(PAYMOS_CRYPTO_ASSETS);
const FIAT_CURRENCY_SET = new Set(PAYMOS_FIAT_CURRENCIES);
const CURRENCY_SET = new Set(PAYMOS_CURRENCIES);
const DEPOSIT_NETWORK_SET = new Set(PAYMOS_DEPOSIT_NETWORKS);
const WITHDRAWAL_NETWORK_SET = new Set(PAYMOS_WITHDRAWAL_NETWORKS);
const DEPOSIT_ONLY_NETWORK_SET = new Set(PAYMOS_DEPOSIT_ONLY_NETWORKS);
const INVOICE_STATUS_SET = new Set(PAYMOS_INVOICE_STATUSES);
const WEBHOOK_EVENT_SET = new Set(PAYMOS_WEBHOOK_EVENTS);
const NON_ZERO_DIGIT_RE = /[1-9]/;

export function isPaymosStablecoin(value) {
  return typeof value === 'string' && STABLECOIN_SET.has(value);
}

export function isPaymosGoldBackedAsset(value) {
  return typeof value === 'string' && GOLD_BACKED_SET.has(value);
}

export function isPaymosCryptoAsset(value) {
  return typeof value === 'string' && CRYPTO_ASSET_SET.has(value);
}

export function isPaymosFiatCurrency(value) {
  return typeof value === 'string' && FIAT_CURRENCY_SET.has(value);
}

export function isPaymosSupportedCurrency(value) {
  return typeof value === 'string' && CURRENCY_SET.has(value);
}

export function isPaymosDepositNetwork(value) {
  return typeof value === 'string' && DEPOSIT_NETWORK_SET.has(value);
}

export function isPaymosWithdrawalNetwork(value) {
  return typeof value === 'string' && WITHDRAWAL_NETWORK_SET.has(value);
}

export function isPaymosDepositOnlyNetwork(value) {
  return typeof value === 'string' && DEPOSIT_ONLY_NETWORK_SET.has(value);
}

export function isPaymosInvoiceStatus(value) {
  return typeof value === 'string' && INVOICE_STATUS_SET.has(value);
}

export function isPaymosWebhookEvent(value) {
  return typeof value === 'string' && WEBHOOK_EVENT_SET.has(value);
}

export function getFiatMinorUnits(code) {
  if (typeof code !== 'string') return null;
  const upper = code.trim().toUpperCase();
  return FIAT_CURRENCY_SET.has(upper) ? FIAT_MINOR_UNITS[upper] : null;
}

export function getCryptoInvoiceDecimals(code) {
  if (typeof code !== 'string') return null;
  const upper = code.trim().toUpperCase();
  return CRYPTO_ASSET_SET.has(upper) ? CRYPTO_INVOICE_DECIMALS[upper] : null;
}

export function getCurrencyMaxDecimals(code) {
  const fiat = getFiatMinorUnits(code);
  if (fiat !== null) return fiat;
  return getCryptoInvoiceDecimals(code);
}

export function getHttpErrorCategory(status) {
  return Object.prototype.hasOwnProperty.call(PAYMOS_HTTP_ERROR_CATEGORIES, status)
    ? PAYMOS_HTTP_ERROR_CATEGORIES[status]
    : undefined;
}

export function isValidNonNegativeDecimalAmount(value) {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed.length > 40) return false;
  return STRICT_DECIMAL_PATTERN.test(trimmed);
}

export function isValidDecimalAmount(value) {
  if (!isValidNonNegativeDecimalAmount(value)) return false;
  return NON_ZERO_DIGIT_RE.test(value.trim());
}

export function validateAmountForCurrency(amount, currency) {
  if (typeof currency !== 'string') {
    return { valid: false, reason: 'Currency must be a supported Paymos currency code.' };
  }
  const upper = currency.trim().toUpperCase();
  if (!CURRENCY_SET.has(upper)) {
    return { valid: false, reason: 'Unsupported Paymos currency code.' };
  }
  if (!isValidDecimalAmount(amount)) {
    return {
      valid: false,
      reason: 'Amount must be a positive decimal string without leading zeros.',
    };
  }
  const trimmed = amount.trim();
  const maxDecimals = getCurrencyMaxDecimals(upper);
  const dotIdx = trimmed.indexOf('.');
  if (dotIdx !== -1 && trimmed.length - dotIdx - 1 > maxDecimals) {
    return {
      valid: false,
      reason: `${upper} supports at most ${maxDecimals} decimal ${maxDecimals === 1 ? 'place' : 'places'}.`,
    };
  }
  return { valid: true, normalized: trimmed, currency: upper, decimals: maxDecimals };
}
