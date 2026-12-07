const axios = require('axios');

// Gophish has no notion of tenants: one API key sees every campaign. Isolation
// is therefore enforced here, against the campaign IDs carried in the JWT.
function createGophishService(gophishConfig) {
  const client = axios.create({
    baseURL: gophishConfig.url,
    timeout: 10_000,
    headers: { Authorization: `Bearer ${gophishConfig.apiKey}` },
  });

  async function getCampaignsForTenant(campaignIds) {
    if (campaignIds.length === 0) return [];
    const allowed = new Set(campaignIds);
    const res = await client.get('/api/campaigns/summary');
    const campaigns = res.data.campaigns || [];
    return campaigns.filter((campaign) => allowed.has(campaign.id));
  }

  return { getCampaignsForTenant };
}

module.exports = { createGophishService };
