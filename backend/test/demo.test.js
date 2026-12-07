const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createApp } = require('../src/app');
const { loadConfig } = require('../src/config');
const { createDemoServices } = require('../src/services/demo');
const { createLlmService } = require('../src/services/llm');

test('demo mode is refused in production', () => {
  assert.throws(() => loadConfig({ DEMO_MODE: 'true', NODE_ENV: 'production' }), /refused/);
});

test('demo mode generates a JWT secret when none is given', () => {
  const config = loadConfig({ DEMO_MODE: 'true', NODE_ENV: 'development' });
  assert.ok(config.jwt.secret.length >= 32);
});

test('the demo token endpoint does not exist outside demo mode', async () => {
  const config = loadConfig({ JWT_SECRET: 'x'.repeat(32), NODE_ENV: 'development' });
  const server = createApp(config, {}).listen(0);
  await new Promise((resolve) => server.once('listening', resolve));
  try {
    const res = await fetch(`http://127.0.0.1:${server.address().port}/demo/token`);
    assert.equal(res.status, 401);
  } finally {
    server.close();
  }
});

let server;
let baseUrl;

before(async () => {
  const config = loadConfig({ DEMO_MODE: 'true', NODE_ENV: 'development' });
  const services = { ...createDemoServices(), llm: createLlmService(config.llm) };
  server = createApp(config, services).listen(0);
  await new Promise((resolve) => server.once('listening', resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(() => server.close());

test('demo end to end: token, alerts, score and phishing', async () => {
  const { token } = await (await fetch(`${baseUrl}/demo/token`)).json();
  const auth = { headers: { Authorization: `Bearer ${token}` } };

  const { alerts } = await (await fetch(`${baseUrl}/alerts`, auth)).json();
  assert.ok(alerts.length >= 3);
  assert.ok(alerts[0].explanation);

  const stats = await (await fetch(`${baseUrl}/stats`, auth)).json();
  assert.ok(stats.score >= 0 && stats.score <= 100);

  const { campaigns } = await (await fetch(`${baseUrl}/phishing`, auth)).json();
  assert.equal(campaigns.length, 2);
});

test('dashboard is served with a CSP that forbids inline scripts', async () => {
  const res = await fetch(`${baseUrl}/dashboard/`);
  assert.equal(res.status, 200);
  const csp = res.headers.get('content-security-policy');
  assert.match(csp, /script-src 'self'/);
  assert.doesNotMatch(csp, /script-src[^;]*unsafe-inline/);
  assert.doesNotMatch(await res.text(), /<script>/);
});
