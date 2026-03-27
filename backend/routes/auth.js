/**
 * SecureAuth Backend — Auth Routes
 * POST /api/auth/register
 * POST /api/auth/login
 * POST /api/auth/otp/verify
 * POST /api/auth/otp/resend
 * POST /api/auth/voice/enroll
 * POST /api/auth/voice/verify
 * POST /api/auth/logout
 */

const express  = require('express');
const bcrypt   = require('bcryptjs');
const jwt      = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const pool     = require('../db');
const { requireAuth } = require('../middleware/auth');
const { generateOTP, sendOTPEmail, addLog, parseUserAgent } = require('../utils');

const router = express.Router();
const DEMO_MODE = process.env.DEMO_MODE === 'true';

// POST /api/auth/register 
router.post('/register', async (req, res) => {
  const { username, email, password, voicePhrase } = req.body;

  if (!username || !email || !password) {
    return res.status(400).json({ error: 'Champs obligatoires manquants.' });
  }
  if (password.length < 4) {
    return res.status(400).json({ error: 'Mot de passe trop court (minimum 4 caractères).' });
  }
  if (!voicePhrase || voicePhrase.trim().length < 3) {
    return res.status(400).json({ error: 'Phrase secrète vocale requise (minimum 3 caractères).' });
  }

  try {
    const exists = await pool.query(
      'SELECT id FROM users WHERE email = $1 OR username = $2',
      [email.toLowerCase(), username.toLowerCase()]
    );
    if (exists.rows.length > 0) {
      return res.status(409).json({ error: 'Email ou nom d\'utilisateur déjà utilisé.' });
    }

    const hash = await bcrypt.hash(password, 12);
    const result = await pool.query(
      `INSERT INTO users (username, email, password_hash, voice_phrase)
       VALUES ($1, $2, $3, $4) RETURNING id, username, email`,
      [username.toLowerCase(), email.toLowerCase(), hash, voicePhrase.trim().toLowerCase()]
    );

    await addLog({
      userId: result.rows[0].id,
      username: result.rows[0].username,
      eventType: 'REGISTER',
      status: 'SUCCESS',
      riskLevel: 'LOW',
      serverCode: `REG_OK_${Math.floor(1000 + Math.random() * 9000)}`,
      req,
    });

    return res.status(201).json({ message: 'Compte créé avec succès.', user: result.rows[0] });
  } catch (err) {
    console.error('[register]', err.message);
    return res.status(500).json({ error: 'Erreur serveur lors de l\'inscription.' });
  }
});


// POST /api/auth/login 
router.post('/login', async (req, res) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({ error: 'Email et mot de passe requis.' });
  }

  try {
    const result = await pool.query(
      'SELECT id, username, email, password_hash FROM users WHERE email = $1',
      [email.toLowerCase()]
    );

    if (result.rows.length === 0) {
      await addLog({ username: email, eventType: 'LOGIN_FAIL', status: 'FAIL', riskLevel: 'MEDIUM',
        serverCode: `AUTH_FAIL_${Math.floor(1000 + Math.random() * 9000)}`, req });
      return res.status(401).json({ error: 'Identifiants incorrects.' });
    }

    const user = result.rows[0];
    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid) {
      await addLog({ userId: user.id, username: user.username, eventType: 'LOGIN_FAIL',
        status: 'FAIL', riskLevel: 'MEDIUM',
        serverCode: `AUTH_FAIL_${Math.floor(1000 + Math.random() * 9000)}`, req });
      return res.status(401).json({ error: 'Identifiants incorrects.' });
    }

    // Facteur 1 validé — créer une session + générer OTP
    const otp = generateOTP();
    const otpExpires = new Date(Date.now() + (parseInt(process.env.OTP_TTL_MINUTES) || 5) * 60000);

    const session = await pool.query(
      `INSERT INTO sessions (user_id, otp_code, otp_expires_at, factor1_ok, ip_address, user_agent)
       VALUES ($1, $2, $3, TRUE, $4, $5) RETURNING id`,
      [user.id, otp, otpExpires, req.ip, req.headers['user-agent']]
    );

    await addLog({ userId: user.id, username: user.username, eventType: 'LOGIN_SUCCESS',
      status: 'SUCCESS', riskLevel: 'LOW',
      serverCode: `AUTH_OK_${Math.floor(1000 + Math.random() * 9000)}`, req });
    await addLog({ userId: user.id, username: user.username, eventType: 'OTP_SENT',
      status: 'SUCCESS', riskLevel: 'LOW',
      serverCode: `OTP_SENT_${Math.floor(1000 + Math.random() * 9000)}`, req });

    let demoOtp = null;
    if (DEMO_MODE) {
      demoOtp = otp; // retourné directement en mode démo
    } else {
      await sendOTPEmail(user.email, otp);
    }

    return res.json({
      message: 'Facteur 1 validé. OTP envoyé.',
      sessionId: session.rows[0].id,
      userId: user.id,
      username: user.username,
      email: user.email,
      demoOtp,   // null en mode réel
    });
  } catch (err) {
    console.error('[login]', err.message);
    return res.status(500).json({ error: 'Erreur serveur lors de la connexion.' });
  }
});

// POST /api/auth/otp/verify 
router.post('/otp/verify', async (req, res) => {
  const { sessionId, otp } = req.body;

  if (!sessionId || !otp) {
    return res.status(400).json({ error: 'sessionId et otp requis.' });
  }

  try {
    const result = await pool.query(
      `SELECT s.id, s.otp_code, s.otp_expires_at, s.factor1_ok, u.id as user_id, u.username, u.email, u.voice_phrase
       FROM sessions s JOIN users u ON s.user_id = u.id
       WHERE s.id = $1`,
      [sessionId]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'Session introuvable.' });
    }

    const session = result.rows[0];

    if (!session.factor1_ok) {
      return res.status(403).json({ error: 'Facteur 1 non validé.' });
    }
    if (new Date() > new Date(session.otp_expires_at)) {
      await addLog({ userId: session.user_id, username: session.username, eventType: 'OTP_FAIL',
        status: 'FAIL', riskLevel: 'HIGH',
        serverCode: `OTP_FAIL_${Math.floor(1000 + Math.random() * 9000)}`, req });
      return res.status(401).json({ error: 'Code OTP expiré.' });
    }
    if (session.otp_code.trim() !== otp.trim()) {
      await addLog({ userId: session.user_id, username: session.username, eventType: 'OTP_FAIL',
        status: 'FAIL', riskLevel: 'HIGH',
        serverCode: `OTP_FAIL_${Math.floor(1000 + Math.random() * 9000)}`, req });
      return res.status(401).json({ error: 'Code OTP incorrect.' });
    }

    await pool.query('UPDATE sessions SET factor2_ok = TRUE WHERE id = $1', [sessionId]);
    await addLog({ userId: session.user_id, username: session.username, eventType: 'OTP_SUCCESS',
      status: 'SUCCESS', riskLevel: 'LOW',
      serverCode: `OTP_OK_${Math.floor(1000 + Math.random() * 9000)}`, req });

    return res.json({
      message: 'Facteur 2 (OTP) validé.',
      hasVoicePhrase: !!session.voice_phrase,
    });
  } catch (err) {
    console.error('[otp/verify]', err.message);
    return res.status(500).json({ error: 'Erreur serveur lors de la vérification OTP.' });
  }
});

// POST /api/auth/otp/resend 
router.post('/otp/resend', async (req, res) => {
  const { sessionId } = req.body;
  if (!sessionId) return res.status(400).json({ error: 'sessionId requis.' });

  try {
    const result = await pool.query(
      'SELECT s.id, s.factor1_ok, u.id as user_id, u.username, u.email FROM sessions s JOIN users u ON s.user_id = u.id WHERE s.id = $1',
      [sessionId]
    );
    if (result.rows.length === 0) return res.status(404).json({ error: 'Session introuvable.' });

    const session = result.rows[0];
    if (!session.factor1_ok) return res.status(403).json({ error: 'Facteur 1 non validé.' });

    const otp = generateOTP();
    const otpExpires = new Date(Date.now() + (parseInt(process.env.OTP_TTL_MINUTES) || 5) * 60000);
    await pool.query('UPDATE sessions SET otp_code = $1, otp_expires_at = $2, factor2_ok = FALSE WHERE id = $3',
      [otp, otpExpires, sessionId]);

    let demoOtp = null;
    if (DEMO_MODE) {
      demoOtp = otp;
    } else {
      await sendOTPEmail(session.email, otp);
    }

    await addLog({ userId: session.user_id, username: session.username, eventType: 'OTP_RESENT',
      status: 'SUCCESS', riskLevel: 'LOW',
      serverCode: `OTP_RESENT_${Math.floor(1000 + Math.random() * 9000)}`, req });

    return res.json({ message: 'Nouveau code OTP envoyé.', demoOtp });
  } catch (err) {
    console.error('[otp/resend]', err.message);
    return res.status(500).json({ error: 'Erreur serveur.' });
  }
});

// POST /api/auth/voice/enroll 
router.post('/voice/enroll', async (req, res) => {
  const { userId, phrase } = req.body;
  if (!userId || !phrase) return res.status(400).json({ error: 'userId et phrase requis.' });

  try {
    await pool.query('UPDATE users SET voice_phrase = $1 WHERE id = $2', [phrase.trim().toLowerCase(), userId]);
    return res.json({ message: 'Phrase vocale enregistrée.' });
  } catch (err) {
    console.error('[voice/enroll]', err.message);
    return res.status(500).json({ error: 'Erreur serveur.' });
  }
});

// POST /api/auth/voice/verify 
router.post('/voice/verify', async (req, res) => {
  const { sessionId, transcript } = req.body;
  if (!sessionId || !transcript) return res.status(400).json({ error: 'sessionId et transcript requis.' });

  try {
    const result = await pool.query(
      `SELECT s.id, s.factor2_ok, u.id as user_id, u.username, u.email, u.voice_phrase
       FROM sessions s JOIN users u ON s.user_id = u.id WHERE s.id = $1`,
      [sessionId]
    );
    if (result.rows.length === 0) return res.status(404).json({ error: 'Session introuvable.' });

    const session = result.rows[0];
    if (!session.factor2_ok) return res.status(403).json({ error: 'Facteur 2 non validé.' });

    const stored = (session.voice_phrase || '').trim().toLowerCase();
    const given  = transcript.trim().toLowerCase();

    if (stored !== given) {
      await addLog({ userId: session.user_id, username: session.username, eventType: 'VOICE_FAIL',
        status: 'FAIL', riskLevel: 'HIGH',
        serverCode: `VOICE_FAIL_${Math.floor(1000 + Math.random() * 9000)}`, req });
      return res.status(401).json({ error: 'Phrase vocale incorrecte.' });
    }

    // Tous les facteurs validés — émettre le JWT final
    const token = jwt.sign(
      { sub: session.user_id, username: session.username, email: session.email },
      process.env.JWT_SECRET,
      { expiresIn: process.env.JWT_EXPIRES_IN || '1h' }
    );

    await pool.query('UPDATE sessions SET factor3_ok = TRUE, jwt_token = $1 WHERE id = $2', [token, sessionId]);

    await addLog({ userId: session.user_id, username: session.username, eventType: 'VOICE_SUCCESS',
      status: 'SUCCESS', riskLevel: 'LOW',
      serverCode: `VOICE_OK_${Math.floor(1000 + Math.random() * 9000)}`, req });
    await addLog({ userId: session.user_id, username: session.username, eventType: 'AUTH_COMPLETE',
      status: 'SUCCESS', riskLevel: 'LOW',
      serverCode: `AUTH_COMPLETE_${Math.floor(1000 + Math.random() * 9000)}`, req });

    return res.json({ message: 'Authentification complète.', token });
  } catch (err) {
    console.error('[voice/verify]', err.message);
    return res.status(500).json({ error: 'Erreur serveur.' });
  }
});

// POST /api/auth/logout 
router.post('/logout', requireAuth, async (req, res) => {
  try {
    await pool.query('DELETE FROM sessions WHERE user_id = $1', [req.user.sub]);
    await addLog({ userId: req.user.sub, username: req.user.username, eventType: 'LOGOUT',
      status: 'SUCCESS', riskLevel: 'LOW',
      serverCode: `LOGOUT_${Math.floor(1000 + Math.random() * 9000)}`, req });
    return res.json({ message: 'Déconnexion réussie.' });
  } catch (err) {
    console.error('[logout]', err.message);
    return res.status(500).json({ error: 'Erreur serveur.' });
  }
});

module.exports = router;
