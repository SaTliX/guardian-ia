# Guardian IA

**Managed security monitoring for small businesses: Wazuh detections, phishing simulations and an LLM that explains alerts in plain language.**

[![CI](https://github.com/SaTliX/guardian-ia/actions/workflows/ci.yml/badge.svg)](https://github.com/SaTliX/guardian-ia/actions/workflows/ci.yml)
![Node.js](https://img.shields.io/badge/Node.js-22+-339933?logo=nodedotjs&logoColor=white)
![Wazuh](https://img.shields.io/badge/SIEM-Wazuh-3595F3)
![License](https://img.shields.io/badge/license-MIT-blue)

> 🇫🇷 Guardian IA est un prototype de SOC managé pour PME : il collecte les alertes
> Wazuh, les traduit en français compréhensible par un non-technicien, calcule un
> score de sécurité et suit les campagnes de sensibilisation au phishing.

![Guardian IA dashboard in demo mode](docs/img/dashboard.png)

**Try it in one command** (sample data, no SIEM needed):

```bash
docker compose up --build        # or: cd backend && npm ci && npm run demo
```

Then open <http://localhost:4000/dashboard/>.

---

## Why

Small businesses rarely have a security team. A SIEM such as Wazuh produces
precise but technical alerts (`Multiple Windows logon failures`, rule level 10)
that a manager cannot act on. Guardian IA sits between the SIEM and the
customer: it keeps only relevant alerts, explains them in two sentences, and
turns the week's activity into a score and a PDF report.

## Architecture

```mermaid
flowchart LR
    A["Windows endpoints<br/>Wazuh agent"] --> M["Wazuh manager<br/>+ custom rules"]
    M --> I[("Wazuh indexer<br/>OpenSearch")]
    I --> B["Guardian IA backend<br/>Node.js · Express"]
    G["Gophish<br/>phishing campaigns"] --> B
    B <--> L["Claude API<br/>(optional)"]
    B --> D["Dashboard"]
    B --> R["Weekly PDF report<br/>(email)"]
```

| Component | Role |
|---|---|
| [`wazuh/rules`](wazuh/rules/guardian_rules.xml) | Custom detection rules, mapped to MITRE ATT&CK |
| [`backend`](backend) | Multi-tenant REST + WebSocket API: alerts, security score, phishing results, PDF reports |
| [`dashboard`](dashboard) | Dashboard served by the backend under `/dashboard/` (no inline script, strict CSP) |
| [`Dockerfile`](Dockerfile), [`docker-compose.yml`](docker-compose.yml) | Non-root, read-only container; one-command demo |

## Features

- **Alerts in plain language**: alerts of level 4 and above are pulled from the
  Wazuh indexer and explained in French by Claude (or by a local mock).
- **Security score**: weekly 0–100 score from critical, high and medium alerts,
  returned as validated structured output, with a deterministic local fallback.
- **Phishing awareness**: results of Gophish campaigns for each customer.
- **Multi-tenant by design**: each customer's JWT lists its Wazuh agents and
  Gophish campaigns; every query is filtered server-side with those lists.
- **Weekly reports**: PDF generation and an opt-in Monday email job.

### Detection rules

| Rule | Detects | MITRE ATT&CK |
|---|---|---|
| 100100 | Successful logon from an IP right after a burst of failed logons | T1110 Brute Force, T1078 Valid Accounts |
| 100101 | RDP logon (type 10) outside business hours | T1021.001 Remote Desktop Protocol |
| 100102 | Account added to the local Administrators group | T1098 Account Manipulation |

The rules are tested in CI against a real Wazuh 4.14 manager
([`wazuh/tests`](wazuh/tests)): Windows Security events are written to the
analysisd queue the way an agent sends them, and the job checks which rule
raised the alert, with positive and negative cases, at a daytime and a
night-time manager clock (11 cases). Those tests found three problems that
reading the XML did not:

- `wazuh-logtest` cannot test these rules: it decodes eventchannel events with
  the generic `json` decoder, so no Windows rule ever matches. The tests use the
  real decoder path instead.
- The first rule used ID 100001, which the default `local_rules.xml` already
  uses: Wazuh logs a warning and silently drops the duplicate. IDs now start at
  100100, and the job fails on any load warning for this file.
- A 4624 logon from a remote IP is taken over by the default rule 92651 and its
  NTLM/RDP children, so the brute-force and RDP rules, attached only to 60106,
  could never fire. They are now attached to the whole chain, and both the
  Negotiate and NTLM paths are tested.

## Security

The first prototype was reviewed like a third-party application, and every
finding was fixed and covered by a test where possible: broken tenant isolation,
stored XSS, disabled TLS verification, prompt injection from monitored
endpoints, weak JWT validation, open CORS, error leakage and vulnerable
dependencies.

➡️ **Full write-up: [docs/security-review.md](docs/security-review.md)**

Controls in place:

- JWT pinned to `HS256` and to an issuer; tenant claims validated; WebSocket
  clients authenticated the same way
- TLS to Wazuh verified against a pinned CA (insecure mode refused in production)
- Alert text treated as untrusted input before reaching the LLM; LLM output
  escaped before reaching the browser
- `helmet` security headers, rate limiting, request size limit, CORS allow-list
- Configuration validated at startup; no default credentials
- Container runs as a non-root user with a read-only filesystem and no Linux capabilities
- CI: tests, `npm audit`, [gitleaks](https://github.com/gitleaks/gitleaks) secret scanning,
  image build with a smoke test, and a [Trivy](https://github.com/aquasecurity/trivy) image scan

## Getting started

### Demo mode

Demo mode replaces Wazuh and Gophish with sample data that mirrors the custom
rules, uses the mock LLM, and hands the dashboard a short-lived token for a
sample customer. It is refused when `NODE_ENV=production`.

| | Command |
|---|---|
| Docker | `docker compose up --build` |
| Node.js 22+ | `cd backend && npm ci && npm run demo` |

Open <http://localhost:4000/dashboard/>.

### Prerequisites for real data

- Node.js 22 or later, or Docker
- A Wazuh 4.x stack (manager, indexer) and optionally Gophish

### Run the backend

```bash
cd backend
npm ci
cp .env.example .env
# Set JWT_SECRET (at least 32 characters), then the Wazuh and Gophish settings
npm start
```

`LLM_MODE=mock` (the default) needs no API key. To use Claude, set
`LLM_MODE=claude` and sign in with `ant auth login`, or set `ANTHROPIC_API_KEY`.

### Get a test token

Tokens are issued by your identity provider in production. For a local test:

```bash
node -e "console.log(require('jsonwebtoken').sign(
  { client_id: 'demo', agentIds: ['001'], campaignIds: [1] },
  process.env.JWT_SECRET, { algorithm: 'HS256', issuer: 'guardian-ia', expiresIn: '1h' }))"
```

### Open the dashboard

Open <http://localhost:4000/dashboard/> and paste the token in the top-right field.

### Install the detection rules

Copy [`wazuh/rules/guardian_rules.xml`](wazuh/rules/guardian_rules.xml) to
`/var/ossec/etc/rules/` on the Wazuh manager and restart it. To replay the
test events against a throwaway manager (Docker, about a minute):

```bash
bash wazuh/tests/run_in_docker.sh day    # and: night
```

### Run the tests

```bash
cd backend
npm test
```

## API

All routes except `/health` require `Authorization: Bearer <JWT>`.

| Method | Route | Returns |
|---|---|---|
| `GET` | `/health` | Service status |
| `GET` | `/alerts` | Latest alerts for the tenant's agents, with explanations |
| `GET` | `/stats` | Security score and alert counts |
| `GET` | `/phishing` | The tenant's Gophish campaigns |
| `POST` | `/reports/generate` | Weekly report as PDF |

## Project status

Guardian IA is a **prototype** built as a student project. Next steps:

- [x] Validate the detection rules against a real Wazuh manager (CI)
- [x] Docker Compose demo with sample data
- [ ] Customer store (PostgreSQL) and incident tracking
- [ ] Production front end

## Tech stack

Node.js · Express 5 · Socket.IO · Wazuh 4 / OpenSearch · Gophish · Claude API · PDFKit · GitHub Actions

## Authors

- [SaTliX](https://github.com/SaTliX)
- [FaresBza](https://github.com/FaresBza)

## License

[MIT](LICENSE)
