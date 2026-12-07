const PDFDocument = require('pdfkit');

async function generateWeeklyPDF(tenant) {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({ margin: 50 });
    const chunks = [];

    doc.on('data', chunk => chunks.push(chunk));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    const dateStr = new Date().toLocaleDateString('fr-FR');

    doc.fontSize(22).text('Guardian IA — Rapport de sécurité hebdomadaire', { align: 'center' });
    doc.moveDown();
    doc.fontSize(12).text(`Client : ${tenant.clientId}`, { align: 'center' });
    doc.text(`Généré le : ${dateStr}`, { align: 'center' });
    doc.moveDown(2);

    doc.fontSize(14).text('Résumé de la semaine');
    doc.moveDown();
    doc.fontSize(11).text('Ce rapport est généré automatiquement par Guardian IA.');
    doc.text('Les détails complets sont disponibles sur votre tableau de bord.');

    doc.end();
  });
}

module.exports = { generateWeeklyPDF };
