const cron = require('node-cron');
const nodemailer = require('nodemailer');
const { generateWeeklyPDF } = require('../services/pdf');

// Sends each customer their weekly PDF report every Monday at 08:00.
// getClients() must return [{ clientId, email }]; the customer store is not
// implemented yet, so the job is opt-in (WEEKLY_REPORTS_ENABLED=true).
function scheduleWeeklyReports(smtpConfig, getClients) {
  const transporter = nodemailer.createTransport({
    host: smtpConfig.host,
    port: smtpConfig.port,
    secure: smtpConfig.port === 465,
    requireTLS: smtpConfig.port !== 465, // never send credentials in clear text
    auth: { user: smtpConfig.user, pass: smtpConfig.pass },
  });

  cron.schedule('0 8 * * 1', async () => {
    const clients = await getClients();
    for (const client of clients) {
      try {
        const pdf = await generateWeeklyPDF(client);
        await transporter.sendMail({
          from: smtpConfig.user,
          to: client.email,
          subject: 'Guardian IA — Votre rapport de sécurité hebdomadaire',
          text: 'Bonjour,\n\nVeuillez trouver ci-joint votre rapport de sécurité de la semaine.\n\nL\'équipe Guardian IA',
          attachments: [{ filename: 'guardian-ia-report.pdf', content: pdf }],
        });
      } catch (err) {
        console.error(`[reports] Failed for ${client.clientId}:`, err.message);
      }
    }
  });

  console.log('[reports] Weekly reports scheduled (Mondays 08:00)');
}

module.exports = { scheduleWeeklyReports };
