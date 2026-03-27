-- ============================================================
-- SecureAuth — Database Initialization Script
-- PostgreSQL 16
-- ============================================================

-- Extensions
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- Table: users 
CREATE TABLE IF NOT EXISTS users (
    id            UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    username      VARCHAR(50)  NOT NULL UNIQUE,
    email         VARCHAR(255) NOT NULL UNIQUE,
    password_hash TEXT         NOT NULL,
    voice_phrase  TEXT,                      -- phrase stockée pour le facteur vocal
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

-- Table: sessions (OTP temporaires) 
CREATE TABLE IF NOT EXISTS sessions (
    id             UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id        UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    otp_code       CHAR(6),
    otp_expires_at TIMESTAMPTZ,
    factor1_ok     BOOLEAN     NOT NULL DEFAULT FALSE,
    factor2_ok     BOOLEAN     NOT NULL DEFAULT FALSE,
    factor3_ok     BOOLEAN     NOT NULL DEFAULT FALSE,
    jwt_token      TEXT,
    ip_address     VARCHAR(45),
    user_agent     TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at     TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '1 hour')
);

-- Table: logs (journal d'activité) 
CREATE TABLE IF NOT EXISTS logs (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     UUID        REFERENCES users(id) ON DELETE SET NULL,
    username    VARCHAR(50),
    event_type  VARCHAR(50) NOT NULL,
    -- Valeurs: LOGIN_ATTEMPT, LOGIN_SUCCESS, LOGIN_FAIL, OTP_SENT, OTP_RESENT,
    --          OTP_SUCCESS, OTP_FAIL, VOICE_SUCCESS, VOICE_FAIL,
    --          AUTH_COMPLETE, PROFILE_VIEW, LOGOUT
    status      VARCHAR(20) NOT NULL DEFAULT 'SUCCESS', -- SUCCESS | FAIL
    risk_level  VARCHAR(10) NOT NULL DEFAULT 'LOW',     -- LOW | MEDIUM | HIGH
    server_code VARCHAR(20),                             -- ex: AUTH_OK_7321
    ip_address  VARCHAR(45),
    user_agent  TEXT,
    os_info     VARCHAR(100),
    browser     VARCHAR(100),
    network_type VARCHAR(50),
    latency_ms  INTEGER,
    metadata    JSONB,                                   -- champs supplémentaires
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Indexes 
CREATE INDEX IF NOT EXISTS idx_logs_user_id    ON logs(user_id);
CREATE INDEX IF NOT EXISTS idx_logs_created_at ON logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_user   ON sessions(user_id);

-- Seed: compte admin par défaut 
-- Mot de passe : 1234 (hashé avec bcrypt, cost 12)
INSERT INTO users (username, email, password_hash, voice_phrase)
VALUES (
    'admin',
    'admin@example.com',
    '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewsBKRi25pAQB7OC',
    'le ciel est bleu'
)
ON CONFLICT DO NOTHING;
