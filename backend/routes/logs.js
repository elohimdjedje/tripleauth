/**
 * SecureAuth Backend — Logs Route
 * GET /api/logs — Journal d'activité (JWT requis)
 */

const express = require('express');
const pool    = require('../db');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

// GET /api/logs
router.get('/', requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, username, event_type, status, risk_level, server_code,
              ip_address, browser, os_info, network_type, latency_ms, metadata, created_at
       FROM logs
       WHERE user_id = $1
       ORDER BY created_at DESC
       LIMIT 200`,
      [req.user.sub]
    );
    return res.json({ logs: result.rows });
  } catch (err) {
    console.error('[logs]', err.message);
    return res.status(500).json({ error: 'Erreur serveur lors de la récupération du journal.' });
  }
});

// GET /api/logs/all (admin only — simple check)
router.get('/all', requireAuth, async (req, res) => {
  if (req.user.username !== 'admin') {
    return res.status(403).json({ error: 'Accès réservé à l\'administrateur.' });
  }
  try {
    const result = await pool.query(
      `SELECT id, username, event_type, status, risk_level, server_code,
              ip_address, browser, os_info, created_at
       FROM logs ORDER BY created_at DESC LIMIT 500`
    );
    return res.json({ logs: result.rows });
  } catch (err) {
    console.error('[logs/all]', err.message);
    return res.status(500).json({ error: 'Erreur serveur.' });
  }
});

module.exports = router;
