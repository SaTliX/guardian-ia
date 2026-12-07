// In-memory stand-ins for Wazuh and Gophish, used when DEMO_MODE=true so the
// project can be tried without a SIEM. Alerts mirror the custom rules in
// wazuh/rules/guardian_rules.xml and common rules of the default ruleset.

const DEMO_AGENTS = ['001', '002', '003'];

const SAMPLE_ALERTS = [
  { minutesAgo: 4, agentId: '002', agent: 'ACCT-PC-02', level: 12, ruleId: '100001',
    description: 'Guardian IA: successful logon after multiple failures from 203.0.113.45' },
  { minutesAgo: 12, agentId: '002', agent: 'ACCT-PC-02', level: 10, ruleId: '60204',
    description: 'Multiple Windows logon failures' },
  { minutesAgo: 38, agentId: '001', agent: 'SRV-FILES-01', level: 12, ruleId: '100003',
    description: 'Guardian IA: account added to local Administrators group' },
  { minutesAgo: 95, agentId: '003', agent: 'RECEPTION-PC', level: 10, ruleId: '100002',
    description: 'Guardian IA: RDP logon outside business hours by j.martin' },
  { minutesAgo: 140, agentId: '001', agent: 'SRV-FILES-01', level: 7, ruleId: '19007',
    description: 'CIS Microsoft Windows Server benchmark: password policy check failed' },
  { minutesAgo: 210, agentId: '003', agent: 'RECEPTION-PC', level: 5, ruleId: '60602',
    description: 'Windows application error event' },
];

const SAMPLE_CAMPAIGNS = [
  { id: 1, name: 'Q4 awareness — fake invoice', status: 'Completed',
    stats: { total: 24, sent: 24, opened: 17, clicked: 6, submitted_data: 2, email_reported: 9 } },
  { id: 2, name: 'Q4 awareness — password expiry', status: 'In progress',
    stats: { total: 24, sent: 24, opened: 11, clicked: 3, submitted_data: 1, email_reported: 12 } },
];

function createDemoServices() {
  return {
    wazuh: {
      async getAlerts(agentIds, limit = 20) {
        const now = Date.now();
        return SAMPLE_ALERTS
          .filter((a) => agentIds.includes(a.agentId))
          .slice(0, limit)
          .map((a, index) => ({
            id: `demo-${index + 1}`,
            timestamp: new Date(now - a.minutesAgo * 60_000).toISOString(),
            rule: { id: a.ruleId, level: a.level, description: a.description },
            agent: { id: a.agentId, name: a.agent },
          }));
      },
    },
    gophish: {
      async getCampaignsForTenant(campaignIds) {
        return SAMPLE_CAMPAIGNS.filter((c) => campaignIds.includes(c.id));
      },
    },
  };
}

const DEMO_TENANT_CLAIMS = { client_id: 'demo-sme', agentIds: DEMO_AGENTS, campaignIds: [1, 2] };

module.exports = { createDemoServices, DEMO_TENANT_CLAIMS };
