const express = require('express');
const { generateWeeklyPDF } = require('../services/pdf');

const ALERTS_TO_EXPLAIN = 3;

// All routes below require an authenticated tenant (see middleware/auth.js)
// and only ever query data scoped to req.tenant.
function createApiRouter({ wazuh, gophish, llm }) {
  const router = express.Router();

  router.get('/alerts', async (req, res, next) => {
    try {
      const alerts = await wazuh.getAlerts(req.tenant.agentIds);
      // Only the most recent alerts are sent to the LLM, to bound cost and latency.
      const explained = await Promise.all(alerts.map(async (alert, index) => ({
        id: alert.id,
        timestamp: alert.timestamp,
        level: alert.rule.level,
        agent: alert.agent.name,
        rule: alert.rule.description,
        explanation: index < ALERTS_TO_EXPLAIN ? await llm.explainAlert(alert) : null,
      })));
      res.json({ alerts: explained });
    } catch (err) {
      next(err);
    }
  });

  router.get('/stats', async (req, res, next) => {
    try {
      const alerts = await wazuh.getAlerts(req.tenant.agentIds, 100);
      const summary = {
        critical: alerts.filter((a) => a.rule.level >= 12).length,
        high: alerts.filter((a) => a.rule.level >= 8 && a.rule.level < 12).length,
        medium: alerts.filter((a) => a.rule.level >= 4 && a.rule.level < 8).length,
        agents: req.tenant.agentIds.length,
      };
      const posture = await llm.scorePosture(summary);
      res.json({ ...posture, summary });
    } catch (err) {
      next(err);
    }
  });

  router.get('/phishing', async (req, res, next) => {
    try {
      const campaigns = await gophish.getCampaignsForTenant(req.tenant.campaignIds);
      res.json({ campaigns });
    } catch (err) {
      next(err);
    }
  });

  router.post('/reports/generate', async (req, res, next) => {
    try {
      const pdf = await generateWeeklyPDF(req.tenant);
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', 'attachment; filename="guardian-ia-report.pdf"');
      res.send(pdf);
    } catch (err) {
      next(err);
    }
  });

  return router;
}

module.exports = { createApiRouter };
