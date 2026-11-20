const path = require('path');
const express = require('express');
const toolsRouter = require('./src/routes/tools');
const { loadTemplates } = require('./src/utils/templateEngine');

const app = express();
const PORT = Number(process.env.PORT) || 3001;

app.set('trust proxy', 1);
app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'public')));

app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok', app: 'BountyBox', phase: 3, port: PORT, templateCount: loadTemplates().length });
});

app.use('/api/tools', toolsRouter);

app.use('/api/*', (_req, res) => {
  res.status(404).json({ status: 'error', summary: 'Unknown API endpoint.', findings: [] });
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`BountyBox listening on http://localhost:${PORT}`);
  });
}

module.exports = app;
