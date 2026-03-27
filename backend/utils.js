/**
 * SecureAuth Backend — Shared utilities
 */

const nodemailer = require('nodemailer');
const pool       = require('./db');

// Generate a 6-digit OTP 
function generateOTP() {
  return String(Math.floor(100000 + Math.random() * 900000));
}

// Send OTP via Nodemailer (mode réel) 
async function sendOTPEmail(to, otp) {
  const isGmail = (process.env.SMTP_HOST || '').includes('gmail');
  
  const transporter = nodemailer.createTransport(isGmail ? {
    service: 'gmail',
    auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
  } : {
    host: process.env.SMTP_HOST,
    port: parseInt(process.env.SMTP_PORT) || 587,
    secure: false,
    auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS },
  });

  await transporter.sendMail({
    from: `"SecureAuth" <${process.env.SMTP_USER}>`,
    to,
    subject: 'Votre code de vérification SecureAuth',
    html: `
      <div style="font-family:Arial,sans-serif;max-width:480px;margin:auto;padding:24px;border:1px solid #e5e7eb;border-radius:8px;">
        <h2 style="color:#1d4ed8;">SecureAuth — Code OTP</h2>
        <p>Votre code de vérification à usage unique :</p>
        <div style="font-size:36px;font-weight:bold;letter-spacing:8px;color:#1d4ed8;padding:16px 0;">${otp}</div>
        <p style="color:#6b7280;font-size:13px;">Ce code expire dans ${process.env.OTP_TTL_MINUTES || 5} minutes. Ne le partagez jamais.</p>
      </div>
    `,
  });
}

// Parse User-Agent string 
function parseUserAgent(ua = '') {
  let browser = 'Inconnu';
  let os      = 'Inconnu';

  if (/Firefox\//.test(ua))        browser = 'Firefox';
  else if (/Edg\//.test(ua))       browser = 'Edge';
  else if (/Chrome\//.test(ua))    browser = 'Chrome';
  else if (/Safari\//.test(ua))    browser = 'Safari';

  if (/Windows NT/.test(ua))       os = 'Windows';
  else if (/Mac OS X/.test(ua))    os = 'macOS';
  else if (/Linux/.test(ua))       os = 'Linux';
  else if (/Android/.test(ua))     os = 'Android';
  else if (/iPhone|iPad/.test(ua)) os = 'iOS';

  return { browser, os };
}

// Insert a log entry 
async function addLog({ userId, username, eventType, status, riskLevel, serverCode, req, metadata }) {
  const ua = req?.headers?.['user-agent'] || '';
  const { browser, os } = parseUserAgent(ua);
  const ip = req?.ip || '0.0.0.0';

  try {
    await pool.query(
      `INSERT INTO logs (user_id, username, event_type, status, risk_level, server_code,
                         ip_address, user_agent, os_info, browser, latency_ms, metadata)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
      [
        userId || null,
        username || null,
        eventType,
        status,
        riskLevel,
        serverCode,
        ip,
        ua,
        os,
        browser,
        Math.floor(Math.random() * 200) + 10,  // latence simulée
        metadata ? JSON.stringify(metadata) : null,
      ]
    );
  } catch (err) {
    console.error('[addLog] Failed to insert log:', err.message);
  }
}

module.exports = { generateOTP, sendOTPEmail, parseUserAgent, addLog };
