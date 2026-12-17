# Security checklist — 26 controls

Statuses: PASS, FAIL, PARTIAL, NOT-APPLICABLE, NEEDS-VERIFICATION, BLOCKED.

## Secrets
1. Scan all available Git refs/history, including deleted blobs. Redact values; report provider/type, commit and path. Recommend rotation. Never rewrite history or rotate without approval.
2. Remove hard-coded credentials. Inject secrets server-side via environment or a secret manager; keep them out of source, fixtures, client bundles and logs.
3. Inventory environment variables; validate required names at startup; distinguish public variables from server-only secrets; provide a value-free `.env.example`.

## Money
4. Recalculate prices, discounts, taxes, currency and totals on the server from trusted catalog/business data.
5. Verify payment webhooks using provider SDK and raw request body; validate signature, event, amount, currency, order, environment, idempotency and replay before fulfillment.

## Forms and data
6. Validate every input server-side: type, length, range, format, ownership and business rules.
7. Prevent XSS with context-aware output encoding, safe templates and safe DOM APIs; sanitize explicitly permitted rich HTML; use CSP as defense-in-depth.
8. Use parameterized queries/ORM binds. Inspect raw SQL and dynamic identifiers/order clauses.
9. Restrict uploads by allowlisted extension, MIME and content signature; cap size/count; randomize names; prevent traversal; store outside webroot/private storage.

## Accounts
10. Password reset tokens must be random, hashed at rest, single-use, <=30-minute expiry, rate-limited and invalidated after use/password change.
11. Verify session/token on every protected request; rotate on login/privilege changes; invalidate on logout; safely rotate/revoke refresh tokens.
12. Store passwords with Argon2id or bcrypt via vetted libraries; never plaintext, MD5, SHA-1 or plain SHA-256.
13. Enforce admin roles/permissions server-side on every route and object; deny by default.

## Session
14. Cookies: HttpOnly, Secure on HTTPS, appropriate SameSite, narrow scope and sensible expiry.
15. Protect state-changing cookie-authenticated requests with CSRF tokens/framework middleware; validate Origin/Referer as defense-in-depth; GET must not mutate.

## Network
16. Enforce HTTPS and HTTP redirect; configure trusted proxies correctly; enable HSTS only when HTTPS is ready.
17. Configure CSP, HSTS, X-Content-Type-Options: nosniff, frame-ancestors or X-Frame-Options, and Referrer-Policy.
18. Restrict CORS to explicit trusted origins/methods/headers; no wildcard for private credentialed APIs.
19. Rate-limit login, signup, reset, OTP and expensive APIs with a shared store where multi-instance.

## Housekeeping
20. Disable debug in production; return generic client errors; log detailed server errors safely with correlation IDs.
21. Run the native dependency audit; assess reachability and compatibility before upgrading.
22. Identify unused packages through usage analysis; propose removal and obtain approval before removal.
23. Prevent public access to .env, .git, backups, dumps, tests, debug endpoints and source maps. Do not delete without approval.

## Trace
24. Log repeated login failures, denied access, suspicious validation failures, rate-limit events and unusual errors. Never log passwords, tokens, secrets or full payment data.

## Attack and report
25. Perform only authorized, non-destructive tests in local/staging scope. No DoS, exfiltration, real payment or third-party testing.
26. Report every finding, severity, location, evidence, fix or remaining action, test result, residual risk and blocked external verification.
