// Central configuration: every setting comes from the environment and is
// validated once at startup, so a missing secret fails fast instead of
// surfacing later as a confusing runtime error.

const crypto = require('crypto');

const MIN_JWT_SECRET_LENGTH = 32;

function required(env, name) {
  const value = env[name];
  if (!value || !value.trim()) {
    throw new Error(`Missing required environment variable: ${name}`);
  }
  return value.trim();
}

function loadConfig(env = process.env) {
  const nodeEnv = env.NODE_ENV || 'production';
  const isProduction = nodeEnv === 'production';

  // Demo mode serves sample data and hands out a demo token without login:
  // useful to try the project, never acceptable on a real deployment.
  const demoMode = env.DEMO_MODE === 'true';
  if (demoMode && isProduction) {
    throw new Error('DEMO_MODE=true is refused when NODE_ENV=production');
  }

  // In demo mode a random secret is generated when none is given, so no
  // secret has to be written in a demo configuration file.
  const jwtSecret = demoMode && !env.JWT_SECRET
    ? crypto.randomBytes(32).toString('hex')
    : required(env, 'JWT_SECRET');
  if (jwtSecret.length < MIN_JWT_SECRET_LENGTH) {
    throw new Error(`JWT_SECRET must be at least ${MIN_JWT_SECRET_LENGTH} characters long`);
  }

  // Disabling TLS verification is only tolerated outside production, for a
  // lab Wazuh install that still uses its self-signed certificates.
  const tlsInsecure = env.WAZUH_TLS_INSECURE === 'true';
  if (tlsInsecure && isProduction) {
    throw new Error('WAZUH_TLS_INSECURE=true is refused when NODE_ENV=production');
  }

  const llmMode = env.LLM_MODE || 'mock';
  if (!['mock', 'claude'].includes(llmMode)) {
    throw new Error('LLM_MODE must be "mock" or "claude"');
  }

  return {
    nodeEnv,
    isProduction,
    demoMode,
    port: Number.parseInt(env.PORT || '4000', 10),
    frontendOrigins: (env.FRONTEND_URL || 'http://localhost:3000')
      .split(',')
      .map((origin) => origin.trim())
      .filter(Boolean),
    jwt: { secret: jwtSecret, issuer: env.JWT_ISSUER || 'guardian-ia' },
    wazuh: {
      apiUrl: env.WAZUH_HOST,
      user: env.WAZUH_USER,
      password: env.WAZUH_PASSWORD,
      indexerUrl: env.OPENSEARCH_URL,
      indexerUser: env.OPENSEARCH_USER,
      indexerPassword: env.OPENSEARCH_PASSWORD,
      caCertPath: env.WAZUH_CA_CERT,
      tlsInsecure,
    },
    gophish: { url: env.GOPHISH_HOST, apiKey: env.GOPHISH_API_KEY },
    llm: { mode: llmMode, model: env.ANTHROPIC_MODEL || 'claude-opus-5-5' },
    smtp: {
      host: env.SMTP_HOST,
      port: Number.parseInt(env.SMTP_PORT || '587', 10),
      user: env.SMTP_USER,
      pass: env.SMTP_PASS,
    },
    reportsEnabled: env.WEEKLY_REPORTS_ENABLED === 'true',
  };
}

module.exports = { loadConfig };
