# Security review & hardening

Self-review of the first prototype (December 2026). Each finding lists the
risk, the fix, and how it is verified.

| # | Finding | Severity | Fix | Verified by |
|---|---|---|---|---|
| 1 | `/phishing` returned **every** Gophish campaign to any authenticated customer (broken tenant isolation) | High | Campaigns filtered against the `campaignIds` claim of the verified JWT | `test/api.test.js` — *phishing campaigns are filtered by tenant* |
| 2 | Dashboard rendered alert fields and LLM output with `innerHTML` (stored XSS from a hostile agent name or log line) | High | All untrusted values escaped before rendering; dashboard script moved out of the page so the CSP (`script-src 'self'`) blocks any injected script | Code review of `dashboard/app.js`; `test/demo.test.js` — *dashboard is served with a CSP that forbids inline scripts* |
| 3 | TLS verification disabled towards Wazuh; OpenSearch credentials defaulted to `admin` / hard-coded password | High | CA pinning via `WAZUH_CA_CERT`; insecure mode opt-in and refused in production; no default credentials | `test/units.test.js` — *config refuses disabled TLS verification in production* |
| 4 | Alert text sent verbatim to the LLM (prompt injection from monitored endpoints); `JSON.parse` on free-form output | Medium | Fields cleaned, length-limited and wrapped in a data block; system prompt marks it untrusted; score via structured output, validated and clamped, with a local fallback | `test/units.test.js` — *untrusted alert fields cannot break out of the data block* |
| 5 | JWT verification without algorithm or issuer pinning; no tenant claim validation | Medium | `HS256` and issuer pinned; agent and campaign IDs validated; 403 on malformed scope | `test/api.test.js` — forged, unsigned (`alg: none`) and wrong-issuer tokens rejected |
| 6 | WebSocket accepted any client | Medium | Same JWT check at handshake; one room per tenant | `test/realtime.test.js` |
| 7 | CORS open to every origin; internal error messages returned to clients | Medium | CORS restricted to `FRONTEND_URL`; generic 500 responses, details logged server-side | `test/api.test.js` — *internal errors are not returned to the client* |
| 8 | Missing `JWT_SECRET` only failed at first request | Low | Configuration validated at startup (secret ≥ 32 characters) | `test/units.test.js` |
| 9 | Vulnerable dependencies (axios, nodemailer, engine.io, …) | High | Dependencies upgraded, unused `pg` and `nodemon` removed; `npm audit` reports 0 vulnerabilities; audit and secret scanning (gitleaks) run in CI | `.github/workflows/ci.yml` |
| 10 | A test JWT was committed in the demo page (expired, signed with a development secret) | Low | Token removed; the dashboard asks for it and keeps it in `sessionStorage` | `grep` + gitleaks in CI |
| 11 | No security headers, no rate limiting, no body size limit | Low | `helmet`, `express-rate-limit` (120 req/min), 100 kB JSON limit | Manual check of response headers |
| 12 | Container image: Trivy found 33 HIGH/CRITICAL vulnerabilities, all in the `npm` copy shipped with the Node base image | High | Multi-stage build; npm, npx, yarn and corepack removed from the runtime image; non-root user, read-only filesystem, no capabilities | Trivy scan in CI (fails on fixable HIGH/CRITICAL) |

## Detection rules

The first rule set referenced parent rules that did not match their
description (a "Microsoft 365" rule built on a Windows rule, a "data
exfiltration" rule built on file-integrity monitoring). It was rewritten as
three Windows rules mapped to MITRE ATT&CK: logon success after a brute force
(T1110, T1078), off-hours RDP logon (T1021.001), and an account added to the
local Administrators group (T1098).

**Status: not yet validated with `wazuh-logtest`.** Validation against sample
events in a lab is the next step.

## Known limitations

- No customer store yet: tenants exist only as JWT claims, and the weekly
  report job is disabled by default.
- The dashboard is a static demo page, not a production front end.
- The Claude integration (`LLM_MODE=claude`) has not been exercised against
  the live API in this review; the default mode is `mock`.

## Demo mode

Demo mode (`DEMO_MODE=true`) exposes `/demo/token`, which issues a token
without authentication. It is therefore refused when `NODE_ENV=production`
(tested in `test/demo.test.js`), the endpoint does not exist outside demo mode,
and the demo container binds to `127.0.0.1` only.
