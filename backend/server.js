/**
 * SecureAuth Backend — Main entry point
 */

require('dotenv').config();
const express    = require('express');
const helmet     = require('helmet');
const cors       = require('cors');
const rateLimit  = require('express-rate-limit');

const authRoutes = require('./routes/auth');
const logsRoutes = require('./routes/logs');

const app  = express();
const PORT = process.env.PORT || 3000;

// Core Middlewares 
app.set('trust proxy', 1);

app.use(helmet({
  contentSecurityPolicy: false,  // géré par Nginx
}));

app.use(cors({
  origin: process.env.CORS_ORIGIN || '*',
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization'],
}));

app.use(express.json({ limit: '10kb' }));

// Rate Limiting 
const globalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,   // 15 minutes
  max: 100,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Trop de requêtes. Réessayez dans 15 minutes.' },
});

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,                     // strict sur les routes auth
  message: { error: 'Trop de tentatives d\'authentification. Réessayez dans 15 minutes.' },
});

app.use(globalLimiter);

// Health check 
app.get('/health', (req, res) => {
  res.json({ status: 'ok', service: 'secureauth-backend', timestamp: new Date().toISOString() });
});

// Routes 
app.use('/api/auth', authLimiter, authRoutes);
app.use('/api/logs', logsRoutes);

// 404 
app.use((req, res) => {
  res.status(404).json({ error: `Route non trouvée: ${req.method} ${req.path}` });
});

// Global error handler 
app.use((err, req, res, next) => {
  console.error('[ERROR]', err.message);
  res.status(err.status || 500).json({ error: err.message || 'Erreur interne du serveur.' });
});

// Start 
if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`[SecureAuth] Backend démarré sur http://localhost:${PORT}`);
    console.log(`[SecureAuth] Mode démo : ${process.env.DEMO_MODE === 'true' ? 'OUI' : 'NON'}`);
  });
}

module.exports = app;  // export pour les tests Jest
