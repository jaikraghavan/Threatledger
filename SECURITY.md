# Security policy

ThreatLedger stores some of an organisation's most sensitive information: its weaknesses, its
risk acceptances and its audit evidence. This document covers how to report vulnerabilities,
which versions are supported, and how the application protects itself.

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

- Use GitHub's **private vulnerability reporting** on this repository
  (*Security → Report a vulnerability*).
- Include affected version or commit, steps to reproduce, impact, and any proof of concept.
- We aim to acknowledge reports within **3 working days** and to agree a fix and disclosure
  timeline within **14 days**. Critical issues are fixed first; we credit reporters unless they
  prefer otherwise.

Please test only against your own installation. Do not access other people's data or degrade
anyone's service.

## Supported versions

| Version | Supported |
|---|---|
| `main` / latest release | ✅ |
| older releases | ❌ (upgrade; migrations are forward-only) |

## Deployment checklist

- Run behind the bundled Caddy reverse proxy (TLS, HSTS) or an equivalent. Never expose gunicorn directly.
- Set `DOMAIN` so Caddy obtains a real certificate; keep `SECURE_SSL_REDIRECT` on.
- Keep the generated `secrets` Docker volume private and back it up separately from data backups.
- Enforce MFA for privileged roles: `MFA_REQUIRED_ROLES=admin,risk_manager`.
- With SSO, turn **Trust IdP MFA** on only if the identity provider really enforces MFA, and set
  **Allowed domains**. Keep at least one break-glass account that signs in with a password and MFA.
- Give SCIM tokens the shortest practical lifetime and revoke them when an integration is removed.
- Give the Django **admin** (superuser) account only to break-glass operators; daily administration
  happens in the app with role-based permissions.
- Schedule `manage.py backup` and test `manage.py restore` on a separate instance.
- Run `manage.py audit_verify` periodically; investigate any failure.
- Watch Dependabot / `pip-audit` / Trivy results from CI.

## Threat model (summary)

**Assets:** risk register and acceptances, control status, evidence files, audit log,
credentials/tokens, framework mappings.

**Actors:** anonymous internet users; authenticated users of each role (who may be curious or
malicious within their role); a compromised user account or API token; a malicious file uploader;
an operator with database access; a compromised upstream data source (ATT&CK/CTID).

| Threat (STRIDE) | Mitigation |
|---|---|
| **Spoofing:** credential stuffing, phishing | Argon2 hashing, 12-char minimum + common-password checks, lockout after 5 failures per username+IP (django-axes), optional/enforceable TOTP MFA with single-use recovery codes, idle (30 min) and absolute (8 h) session timeouts, session key rotation on login |
| **Spoofing:** stolen API token | Tokens are random 256-bit secrets, stored only as SHA-256, prefix lookup with constant-time compare, expiry (≤ 1 year), revocation, per-user rate limits, act only with the owner's role |
| **Spoofing:** guessed or leaked vendor questionnaire link (the only public pages besides sign-in) | 256-bit random tokens stored only as SHA-256; one link per assignment, expiring (≤ 90 days), revocable, replaced on reissue; the token is exchanged for a session on first use and the browser is redirected to a token-free URL; `Referrer-Policy: no-referrer`, `noindex`, `no-store`; per-IP rate limits (20 link attempts, 300 requests per 10 min); the token sits in the query string, which the access log omits and the log scrubber redacts; a link reaches exactly one questionnaire and nothing else |
| **Spoofing:** forged or replayed SSO sign-in | OIDC: authorization code + PKCE (S256), single-use state and nonce in the session, ID-token signature verified against the issuer's JWKS (RS256/ES256/PS256/EdDSA only), issuer, audience, expiry checked, `email_verified: false` refused, discovery issuer must match. SAML: assertions must be signed (xmlsec1, IdP metadata), IdP-initiated responses refused, request IDs are one-time (cache, 10 min) so responses cannot be replayed. Both: per-IP rate limit, post-login redirect limited to local paths, failures audited |
| **Elevation:** account takeover through IdP email claims | Accounts link by IdP subject after the first sign-in; email matching is limited to allowed domains; inactive users and **all superusers** are refused; auto-provisioning is off by default and needs an explicit role |
| **Elevation / disclosure:** admin points an OIDC provider at deployment secrets | The client-secret variable name must start with `OIDC_`, checked when the provider is saved and again when the secret is read, so `DJANGO_SECRET_KEY`, database or Redis passwords can never be sent to an admin-chosen token endpoint |
| **Spoofing:** stolen or leaked SCIM token | 256-bit tokens stored only as SHA-256, prefix lookup with constant-time compare, expiry (≤ 2 years), revocation, rate limit; scope is user provisioning only (no GRC data); cannot grant or remove Admin, cannot see or change superusers; every change audited with the token's name |
| **Spoofing:** second factor bypass | Security keys (WebAuthn) verify challenge, origin, RP ID hash, signature and a monotonic sign counter (clones are refused); challenges are single-use; while a session has not passed its second factor it cannot register a new key; failed verifications are audited |
| **Elevation:** custom roles | Only users with `manage_users` create custom roles; unknown capabilities are dropped; nobody can change their own role; superusers are managed only in the Django admin |
| **Repudiation / tampering:** incident records | Incident timelines are append-only and every change is audited; regulatory deadlines are derived from the awareness time, so corrections are visible and cannot silently hide a missed deadline |
| **Tampering:** audit log edits | Append-only model/queryset guards, PostgreSQL trigger blocking UPDATE/DELETE/TRUNCATE, SHA-256 hash chain verified by `audit_verify` |
| **Tampering:** CSRF | Django CSRF on every form and HTMX request (token in `hx-headers`), SameSite cookies |
| **Tampering:** malicious data import | ATT&CK/CTID downloads only from allowlisted HTTPS URLs (re-checked after redirects), size caps, SHA-256 recorded; framework files validated before any write; YAML parsed with `safe_load` |
| **Repudiation** | Every write goes through a service that records actor, IP (proxy-aware), request ID and before/after values |
| **Information disclosure:** broken access control | Single capability matrix, deny-by-default (`tl_access` required on every view, enforced by a URL-sweep test), object-level checks (owners, business-unit scope), API uses the same checks |
| **Information disclosure:** evidence files | Extension allowlist plus content sniffing (no HTML/SVG/macros), random storage names outside the web root, permission-checked downloads served as attachments with `nosniff` and `CSP: sandbox`, every download audited |
| **Information disclosure:** XSS | Template auto-escaping, ATT&CK Markdown rendered by an escaping allowlist renderer, strict CSP (`script-src 'self'`, `style-src 'self'`, no inline scripts/styles: enforced by tests), HTMX `allowEval` off |
| **Information disclosure:** spreadsheet formula injection | Every exported text cell is neutralised; Excel cells are written as explicit strings |
| **Information disclosure:** logs | JSON logs with request IDs; a scrubber redacts passwords, tokens, cookies and URL credentials |
| **Denial of service** | Rate limits on the API, upload size caps (Caddy 30 MB, app 25 MB), bounded query counts per page (tested), import size caps |
| **Elevation of privilege** | Django admin is superuser-only; control owners can change only operational fields of their own controls; segregation of duties on risk acceptance, exceptions, policy approval, finding closure, questionnaire review, evidence review and control-status approval (optional four-eyes); non-root, read-only containers with all capabilities dropped |
| **Supply chain** | Pinned, hashed lockfile; GitHub Actions pinned by commit SHA; vendored JS pinned with checksums; pip-audit, bandit and Trivy in CI; PostgreSQL client installed from PGDG with a pinned key fingerprint |

**Out of scope / residual risks:** a malicious superuser or database administrator can destroy data
(the hash chain makes audit tampering *detectable*, not impossible); seeded framework content and
mappings are indicative, not legal advice; backups contain sensitive data and must be protected by
whoever stores them.
