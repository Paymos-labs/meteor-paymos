# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.x` | Yes |

## Reporting a Vulnerability

Please report security vulnerabilities privately to **security@paymos.io** instead of opening a public GitHub issue. Include:

- A clear description of the issue and affected component (`paymoslabs:paymos`).
- Minimal reproduction steps or proof-of-concept payloads (never include live credentials).
- Suggested remediation if known.

We acknowledge security reports promptly and coordinate disclosure once a fix is released.

## Security Practices in `paymoslabs:paymos`

- **Server-only execution:** `package.js` registers `src/index.js` strictly for the `'server'` architecture so API keys, signing secrets, and webhook verification secrets are never bundled into Meteor client code.
- **Zero external npm dependencies:** Uses only Node.js built-ins (`crypto`, `http`, `https`, and `fetch`), eliminating transitive supply-chain dependencies.
- **Strict origin lock & no redirects:** `PaymosClient` defaults to `https://api.paymos.io` for both Sandbox and Production keys, disables HTTP redirects (`redirect: 'error'`), and caps response body reads at 2 MiB.
- **Constant-time webhook verification:** `verifyWebhookSignature` evaluates every `(secret, v1)` pair using `crypto.timingSafeEqual` with zero early exit, enforces `X-Webhook-Signature` strictly, enforces bounded header/payload sizes and replay tolerance, and supports `previousSecret` rotation. See [Webhook Verification](https://paymos.io/docs/webhooks/verify).
- **RFC 9457 error handling:** `createMeteorWebhookMiddleware` returns sanitized `application/problem+json; charset=utf-8` responses with `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and zero internal exception leakage. See [Error Codes](https://paymos.io/docs/errors/codes).
