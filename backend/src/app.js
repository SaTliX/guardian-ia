const path = require('path');
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const { rateLimit } = require('express-rate-limit');
const { authenticate } = require('./middleware/auth');
const { createApiRouter } = require('./routes/api');
const { DEMO_TENANT_CLAIMS } = require('./services/demo');

const DASHBOARD_DIR = path.join(__dirname, '..', '..', 'dashboard');

// The app is built from injected config and services so tests can run it
// against fakes, without Wazuh, Gophish or the Claude API.
function createApp(config, services) {
  const app = express();
  app.disable('x-powered-by');

  // Helmet's default CSP (script-src 'self') applies to the dashboard too:
  // it ships no inline script, so injected markup cannot run code.
  app.use(helmet());
  app.use(cors({ origin: config.frontendOrigins }));
  app.use(express.json({ limit: '100kb' }));

  app.get('/health', (req, res) => {
    res.json({ status: 'ok' });
  });

  app.use('/dashboard', express.static(DASHBOARD_DIR));
  app.get('/', (req, res) => res.redirect('/dashboard/'));

  app.use(rateLimit({ windowMs: 60_000, limit: 120, standardHeaders: 'draft-8', legacyHeaders: false }));

  if (config.demoMode) {
    // Demo only (refused in production by loadConfig): issues a short-lived
    // token for the sample tenant so the dashboard works without a login.
    app.get('/demo/token', (req, res) => {
      const token = jwt.sign(DEMO_TENANT_CLAIMS, config.jwt.secret, {
        algorithm: 'HS256',
        issuer: config.jwt.issuer,
        expiresIn: '1h',
      });
      res.json({ token });
    });
  }

  app.use(authenticate(config.jwt), createApiRouter(services));

  app.use((req, res) => {
    res.status(404).json({ error: 'Not found' });
  });

  // Internal details are logged server-side, never returned to the client.
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    console.error(`[error] ${req.method} ${req.path}:`, err.message);
    res.status(500).json({ error: 'Internal server error' });
  });

  return app;
}

module.exports = { createApp };
