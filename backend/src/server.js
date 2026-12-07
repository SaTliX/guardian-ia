require('dotenv').config({ quiet: true });

const http = require('http');
const { loadConfig } = require('./config');
const { createApp } = require('./app');
const { attachRealtime } = require('./realtime');
const { createWazuhService } = require('./services/wazuh');
const { createGophishService } = require('./services/gophish');
const { createLlmService } = require('./services/llm');
const { scheduleWeeklyReports } = require('./jobs/weeklyReport');

const config = loadConfig();
const services = {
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
  console.log(`Guardian IA backend listening on port ${config.port} (${config.nodeEnv}, LLM: ${config.llm.mode})`);
});
