const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const jwt = require('jsonwebtoken');
const { createApp } = require('../src/app');
const { loadConfig } = require('../src/config');

const SECRET = require('crypto').randomBytes(32).toString('hex');
const config = loadConfig({ JWT_SECRET: SECRET, NODE_ENV: 'test' });

const ALERTS = [
  { id: '1', timestamp: '2026-12-01T10:00:00Z', rule: { level: 12, description: 'Brute force' }, agent: { name: 'PC-1' } },
  { id: '2', timestamp: '2026-12-01T09:00:00Z', rule: { level: 5, description: 'Config issue' }, agent: { name: 'PC-1' } },
];
const CAMPAIGNS = [{ id: 1, name: 'Tenant A campaign' }, { id: 2, name: 'Tenant B campaign' }];

// Fakes record which agent IDs they were queried with, to prove tenant scoping.
const calls = { agentIds: [] };
const services = {
  wazuh: {
    async getAlerts(agentIds) {
      calls.agentIds.push(agentIds);
      return ALERTS;
    },
  },
  gophish: {
    async getCampaignsForTenant(ids) {
      return CAMPAIGNS.filter((c) => ids.includes(c.id));
    },
  },
  llm: {
    async explainAlert() { return 'explication'; },
    async scorePosture() { return { score: 80, explanation: 'ok' }; },
  },
};

let server;
let baseUrl;

before(async () => {
  server = createApp(config, services).listen(0);
  await new Promise((resolve) => server.once('listening', resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(() => server.close());

function token(claims, options = {}) {
  return jwt.sign(claims, options.secret || SECRET, {
    algorithm: 'HS256',
    issuer: options.issuer || 'guardian-ia',
    expiresIn: '5m',
  });
}

const tenantA = { client_id: 'tenant-a', agentIds: ['001'], campaignIds: [1] };

function get(path, bearer) {
  const headers = bearer ? { Authorization: `Bearer ${bearer}` } : {};
  return fetch(`${baseUrl}${path}`, { headers });
}

test('health is public and leaks no environment details', async () => {
  const res = await get('/health');
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { status: 'ok' });
  assert.equal(res.headers.get('x-powered-by'), null);
});

test('API rejects missing, forged and unsigned tokens', async () => {
  assert.equal((await get('/alerts')).status, 401);
  assert.equal((await get('/alerts', token(tenantA, { secret: require('crypto').randomBytes(32).toString('hex') }))).status, 401);
  assert.equal((await get('/alerts', token(tenantA, { issuer: 'someone-else' }))).status, 401);

  const unsigned = jwt.sign(tenantA, null, { algorithm: 'none', issuer: 'guardian-ia' });
  assert.equal((await get('/alerts', unsigned)).status, 401);
});

test('tokens without a valid tenant scope are refused', async () => {
  assert.equal((await get('/alerts', token({ client_id: 'x', agentIds: [] }))).status, 403);
  assert.equal((await get('/alerts', token({ client_id: 'x', agentIds: ['*'] }))).status, 403);
});

test('alerts are queried only for the tenant agents', async () => {
  const res = await get('/alerts', token(tenantA));
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.alerts.length, 2);
  assert.deepEqual(calls.agentIds.at(-1), ['001']);
});

test('phishing campaigns are filtered by tenant', async () => {
  const res = await get('/phishing', token(tenantA));
  const body = await res.json();
  assert.deepEqual(body.campaigns.map((c) => c.id), [1]);
});

test('internal errors are not returned to the client', async () => {
  const failing = createApp(config, {
    ...services,
    wazuh: { async getAlerts() { throw new Error('connect ECONNREFUSED 10.0.0.5:9200'); } },
  }).listen(0);
  await new Promise((resolve) => failing.once('listening', resolve));
  try {
    const res = await fetch(`http://127.0.0.1:${failing.address().port}/alerts`, {
      headers: { Authorization: `Bearer ${token(tenantA)}` },
    });
    assert.equal(res.status, 500);
    assert.doesNotMatch(await res.text(), /10\.0\.0\.5/);
  } finally {
    failing.close();
  }
});
