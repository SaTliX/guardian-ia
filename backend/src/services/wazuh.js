const fs = require('fs');
const https = require('https');
const axios = require('axios');

function buildHttpsAgent({ caCertPath, tlsInsecure }) {
  if (caCertPath) {
    // Preferred: trust the Wazuh root CA explicitly.
    return new https.Agent({ ca: fs.readFileSync(caCertPath) });
  }
  if (tlsInsecure) {
    console.warn('[wazuh] TLS certificate verification is DISABLED (lab mode only)');
    return new https.Agent({ rejectUnauthorized: false });
  }
  return new https.Agent();
}

function createWazuhService(wazuhConfig) {
  const httpsAgent = buildHttpsAgent(wazuhConfig);
  const timeout = 10_000;

  const apiClient = axios.create({ baseURL: wazuhConfig.apiUrl, httpsAgent, timeout });
  const indexerClient = axios.create({
    baseURL: wazuhConfig.indexerUrl,
    httpsAgent,
    timeout,
    auth: { username: wazuhConfig.indexerUser, password: wazuhConfig.indexerPassword },
  });

  async function getToken() {
    const res = await apiClient.post('/security/user/authenticate', {}, {
      auth: { username: wazuhConfig.user, password: wazuhConfig.password },
    });
    return res.data.data.token;
  }

  // Alerts are always filtered by the tenant's agent IDs on the server side.
  async function getAlerts(agentIds, limit = 20) {
    const query = {
      size: Math.min(limit, 500),
      sort: [{ timestamp: { order: 'desc' } }],
      query: {
        bool: {
          filter: [
            { terms: { 'agent.id': agentIds } },
            { range: { 'rule.level': { gte: 4 } } },
          ],
        },
      },
    };
    const res = await indexerClient.post('/wazuh-alerts-*/_search', query);
    return res.data.hits.hits.map((hit) => hit._source);
  }

  async function getAgents(agentIds) {
    const token = await getToken();
    const res = await apiClient.get('/agents', {
      headers: { Authorization: `Bearer ${token}` },
      params: { agents_list: agentIds.join(','), select: 'id,name,status' },
    });
    return res.data.data.affected_items;
  }

  return { getAlerts, getAgents };
}

module.exports = { createWazuhService };
