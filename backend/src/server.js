require('dotenv').config({ quiet: true });

const http = require('http');
const { loadConfig } = require('./config');
const { createApp } = require('./app');
const { attachRealtime } = require('./realtime');
const { createWazuhService } = require('./services/wazuh');
const { createGophishService } = require('./services/gophish');
const { createLlmService } = require('./services/llm');
const { createDemoServices } = require('./services/demo');
const { scheduleWeeklyReports } = require('./jobs/weeklyReport');

const config = loadConfig();
const services = config.demoMode
  ? { ...createDemoServices(), llm: createLlmService(config.llm) }
  : {
    wazuh: createWazuhService(config.wazuh),
    gophish: createGophishService(config.gophish),
    llm: createLlmService(config.llm),
  };

const app = createApp(config, services);
const server = http.createServer(app);

app.set('io', attachRealtime(server, config));

if (config.reportsEnabled) {
  scheduleWeeklyReports(config.smtp, async () => []); // TODO: customer store
}

server.listen(config.port, () => {
  console.log(`Guardian IA backend listening on port ${config.port} (${config.nodeEnv}, LLM: ${config.llm.mode}${config.demoMode ? ", DEMO MODE" : ""})`);
  if (config.demoMode) console.log(`Dashboard: http://localhost:${config.port}/dashboard/`);
});
