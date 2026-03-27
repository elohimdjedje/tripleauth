/**
 * SecureAuth — Jest Tests: Auth Routes
 * Run: npm test
 */

process.env.PORT         = '3001';
process.env.NODE_ENV     = 'test';
process.env.DEMO_MODE    = 'true';
process.env.JWT_SECRET   = 'test_jwt_secret_123';
process.env.JWT_EXPIRES_IN = '1h';
process.env.OTP_TTL_MINUTES = '5';

const request = require('supertest');
const bcrypt  = require('bcryptjs');
const jwt     = require('jsonwebtoken');

// Mock the DB pool 
jest.mock('../db', () => {
  const mockUsers = new Map();
  const mockSessions = new Map();
  const mockLogs = [];

  // Seed admin user
  const adminId = 'admin-uuid-001';
  mockUsers.set('admin@example.com', {
    id: adminId,
    username: 'admin',
    email: 'admin@example.com',
    password_hash: '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewsBKRi25pAQB7OC', // "1234"
    voice_phrase: 'le ciel est bleu',
  });

  return {
    query: jest.fn(async (sql, params = []) => {
      const s = sql.trim().toLowerCase();

      // SELECT user by email or username
      if (s.includes('select') && s.includes('from users') && s.includes('email = $1')) {
        const user = mockUsers.get((params[0] || '').toLowerCase());
        return { rows: user ? [user] : [] };
      }

      // CHECK duplicate (register)
      if (s.includes('where email = $1 or username = $2')) {
        const byEmail    = mockUsers.get(params[0]);
        const byUsername = [...mockUsers.values()].find(u => u.username === params[1]);
        return { rows: byEmail || byUsername ? [{}] : [] };
      }

      // INSERT user (register)
      if (s.includes('insert into users') && s.includes('password_hash')) {
        const id = `user-${Date.now()}`;
        const user = { id, username: params[0], email: params[1], password_hash: params[2], voice_phrase: null };
        mockUsers.set(params[1], user);
        return { rows: [{ id, username: params[0], email: params[1] }] };
      }

      // INSERT session
      if (s.includes('insert into sessions')) {
        const id = `sess-${Date.now()}`;
        const user = [...mockUsers.values()].find(u => u.id === params[0]);
        mockSessions.set(id, {
          id,
          user_id: params[0],
          otp_code: params[1],
          otp_expires_at: params[2],
          factor1_ok: true,
          factor2_ok: false,
          factor3_ok: false,
          username: user?.username,
          email: user?.email,
          voice_phrase: user?.voice_phrase,
        });
        return { rows: [{ id }] };
      }

      // SELECT session
      if (s.includes('from sessions s join users u')) {
        const session = mockSessions.get(params[0]);
        if (!session) return { rows: [] };
        const user = [...mockUsers.values()].find(u => u.id === session.user_id);
        return { rows: [{ ...session, user_id: session.user_id, username: user?.username, email: user?.email, voice_phrase: user?.voice_phrase }] };
      }

      // UPDATE session factor2_ok
      if (s.includes('update sessions set factor2_ok = true')) {
        const session = mockSessions.get(params[0]);
        if (session) session.factor2_ok = true;
        return { rows: [] };
      }

      // UPDATE session factor3_ok
      if (s.includes('update sessions set factor3_ok = true')) {
        const session = mockSessions.get(params[0]);
        if (session) { session.factor3_ok = true; session.jwt_token = params[1]; }
        return { rows: [] };
      }

      // UPDATE otp resend
      if (s.includes('update sessions set otp_code')) {
        const session = mockSessions.get(params[2]);
        if (session) { session.otp_code = params[0]; session.otp_expires_at = params[1]; session.factor2_ok = false; }
        return { rows: [] };
      }

      // UPDATE voice phrase
      if (s.includes('update users set voice_phrase')) {
        const user = [...mockUsers.values()].find(u => u.id === params[1]);
        if (user) user.voice_phrase = params[0];
        return { rows: [] };
      }

      // DELETE sessions (logout)
      if (s.includes('delete from sessions')) {
        return { rows: [] };
      }

      // INSERT log
      if (s.includes('insert into logs')) {
        mockLogs.push({ event: params[2] });
        return { rows: [] };
      }

      return { rows: [] };
    }),
    on: jest.fn(),
  };
});

const app = require('../server');

// Helpers 
let sessionId;
let adminToken;

// Suite: POST /api/auth/register 
describe('POST /api/auth/register', () => {
  it('crée un compte valide', async () => {
    const res = await request(app).post('/api/auth/register').send({
      username: 'testuser',
      email: 'test@example.com',
      password: 'password123',
    });
    expect(res.status).toBe(201);
    expect(res.body).toHaveProperty('message');
  });

  it('refuse si champs manquants', async () => {
    const res = await request(app).post('/api/auth/register').send({ username: 'x' });
    expect(res.status).toBe(400);
  });

  it('refuse si mot de passe trop court', async () => {
    const res = await request(app).post('/api/auth/register').send({
      username: 'short',
      email: 'short@example.com',
      password: 'abc',
    });
    expect(res.status).toBe(400);
  });

  it('refuse si email déjà utilisé', async () => {
    const res = await request(app).post('/api/auth/register').send({
      username: 'admin2',
      email: 'admin@example.com',
      password: 'password123',
    });
    expect(res.status).toBe(409);
  });
});

// Suite: POST /api/auth/login 
describe('POST /api/auth/login', () => {
  it('connecte admin avec bons identifiants', async () => {
    const res = await request(app).post('/api/auth/login').send({
      email: 'admin@example.com',
      password: '1234',
    });
    expect(res.status).toBe(200);
    expect(res.body).toHaveProperty('sessionId');
    expect(res.body).toHaveProperty('demoOtp');
    sessionId = res.body.sessionId;
  });

  it('refuse un mot de passe incorrect', async () => {
    const res = await request(app).post('/api/auth/login').send({
      email: 'admin@example.com',
      password: 'mauvais',
    });
    expect(res.status).toBe(401);
  });

  it('refuse un email inconnu', async () => {
    const res = await request(app).post('/api/auth/login').send({
      email: 'inconnu@example.com',
      password: '1234',
    });
    expect(res.status).toBe(401);
  });

  it('refuse si champs manquants', async () => {
    const res = await request(app).post('/api/auth/login').send({ email: 'admin@example.com' });
    expect(res.status).toBe(400);
  });
});

// Suite: POST /api/auth/otp/verify 
describe('POST /api/auth/otp/verify', () => {
  let validOtp;

  beforeAll(async () => {
    const res = await request(app).post('/api/auth/login').send({
      email: 'admin@example.com',
      password: '1234',
    });
    sessionId = res.body.sessionId;
    validOtp  = res.body.demoOtp;
  });

  it('valide un OTP correct', async () => {
    const res = await request(app).post('/api/auth/otp/verify').send({ sessionId, otp: validOtp });
    expect(res.status).toBe(200);
  });

  it('refuse un OTP incorrect', async () => {
    const loginRes = await request(app).post('/api/auth/login').send({
      email: 'admin@example.com', password: '1234',
    });
    const res = await request(app).post('/api/auth/otp/verify').send({
      sessionId: loginRes.body.sessionId,
      otp: '000000',
    });
    expect(res.status).toBe(401);
  });

  it('refuse sans sessionId', async () => {
    const res = await request(app).post('/api/auth/otp/verify').send({ otp: '123456' });
    expect(res.status).toBe(400);
  });

  it('refuse session introuvable', async () => {
    const res = await request(app).post('/api/auth/otp/verify').send({
      sessionId: 'fake-session-id',
      otp: '123456',
    });
    expect(res.status).toBe(404);
  });
});

// Suite: POST /api/auth/voice/verify 
describe('POST /api/auth/voice/verify', () => {
  let voiceSessionId;

  beforeAll(async () => {
    const loginRes = await request(app).post('/api/auth/login').send({
      email: 'admin@example.com', password: '1234',
    });
    voiceSessionId = loginRes.body.sessionId;
    const otp = loginRes.body.demoOtp;
    await request(app).post('/api/auth/otp/verify').send({ sessionId: voiceSessionId, otp });
  });

  it('valide une phrase vocale correcte et retourne un JWT', async () => {
    const res = await request(app).post('/api/auth/voice/verify').send({
      sessionId: voiceSessionId,
      transcript: 'le ciel est bleu',
    });
    expect(res.status).toBe(200);
    expect(res.body).toHaveProperty('token');
    adminToken = res.body.token;
  });

  it('refuse une phrase vocale incorrecte', async () => {
    const loginRes = await request(app).post('/api/auth/login').send({
      email: 'admin@example.com', password: '1234',
    });
    const otp = loginRes.body.demoOtp;
    await request(app).post('/api/auth/otp/verify').send({
      sessionId: loginRes.body.sessionId, otp,
    });
    const res = await request(app).post('/api/auth/voice/verify').send({
      sessionId: loginRes.body.sessionId,
      transcript: 'mauvaise phrase',
    });
    expect(res.status).toBe(401);
  });
});

// Suite: GET /api/logs 
describe('GET /api/logs', () => {
  it('retourne les logs avec un JWT valide', async () => {
    // Mock the logs query
    const pool = require('../db');
    pool.query.mockResolvedValueOnce({ rows: [{ event_type: 'LOGIN_SUCCESS', created_at: new Date() }] });

    const res = await request(app).get('/api/logs').set('Authorization', `Bearer ${adminToken}`);
    expect(res.status).toBe(200);
    expect(res.body).toHaveProperty('logs');
  });

  it('refuse sans token', async () => {
    const res = await request(app).get('/api/logs');
    expect(res.status).toBe(401);
  });
});

// Suite: Health Check 
describe('GET /health', () => {
  it('retourne status ok', async () => {
    const res = await request(app).get('/health');
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('ok');
  });
});
