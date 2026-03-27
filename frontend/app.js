/**
 * APPLICATION SECUREAUTH - AUTHENTIFICATION MULTI-FACTEURS (MFA)
 *
 * Version 2.0 — Backend REST API
 * Flux : Inscription → Facteur 1 (login/mdp) → Facteur 2 (OTP email) → Facteur 3 (voix) → Dashboard
 */

// CONFIGURATION 

const API_BASE = '/api';   // proxyfié par Nginx vers backend:3000

// ÉTAT DE SESSION 

let session = {
    sessionId: null,   // ID de session retourné par POST /api/auth/login
    userId: null,
    username: null,
    email: null,
    loginTime: null,
    ip: null,
    browser: null,
    os: null,
    factors: [],
    jwtToken: null,    // JWT retourné après validation du facteur 3
};

// HELPER API

async function apiRequest(method, path, body) {
    const opts = {
        method,
        headers: { 'Content-Type': 'application/json' },
    };
    if (session.jwtToken) {
        opts.headers['Authorization'] = `Bearer ${session.jwtToken}`;
    }
    if (body) opts.body = JSON.stringify(body);

    const res = await fetch(API_BASE + path, opts);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `Erreur ${res.status}`);
    return data;
}

// UTILITAIRES UI

function showScreen(id) {
    document.querySelectorAll('.screen').forEach(s => s.classList.remove('active'));
    document.getElementById(id).classList.add('active');
    window.scrollTo(0, 0);
}

function fakeIP() {
    const r = () => Math.floor(Math.random() * 255);
    return `${r()}.${r()}.${r()}.${r()}`;
}

function getBrowser() {
    const ua = navigator.userAgent;
    let name = 'Inconnu', version = '';
    if (ua.includes('Firefox')) { name = 'Firefox'; version = ua.match(/Firefox\/([\d.]+)/)?.[1] || ''; }
    else if (ua.includes('Edg')) { name = 'Edge'; version = ua.match(/Edg\/([\d.]+)/)?.[1] || ''; }
    else if (ua.includes('Chrome')) { name = 'Chrome'; version = ua.match(/Chrome\/([\d.]+)/)?.[1] || ''; }
    else if (ua.includes('Safari')) { name = 'Safari'; version = ua.match(/Version\/([\d.]+)/)?.[1] || ''; }
    return version ? `${name} ${version.split('.')[0]}` : name;
}

function getOS() {
    const ua = navigator.userAgent;
    if (ua.includes('Windows NT 10')) return 'Windows 10/11';
    if (ua.includes('Windows')) return 'Windows';
    if (ua.includes('Mac OS X')) return 'macOS';
    if (ua.includes('Linux')) return 'Linux';
    if (ua.includes('Android')) return 'Android';
    if (ua.includes('iPhone') || ua.includes('iPad')) return 'iOS';
    return 'OS inconnu';
}

function fakeNetworkType() {
    const types = ['Wi-Fi', '4G LTE', 'Ethernet', '5G', 'Fibre'];
    return types[Math.floor(Math.random() * types.length)];
}

function fakeLocation() {
    const cities = ['Paris, FR', 'Lyon, FR', 'Marseille, FR', 'Bordeaux, FR', 'Toulouse, FR', 'Nice, FR'];
    return cities[Math.floor(Math.random() * cities.length)];
}

function formatDate(date) {
    return new Date(date).toLocaleDateString('fr-FR', {
        day: '2-digit', month: '2-digit', year: 'numeric',
        hour: '2-digit', minute: '2-digit', second: '2-digit'
    });
}

function getSessionDuration() {
    if (!session.loginTime) return null;
    const s = Math.floor((Date.now() - new Date(session.loginTime)) / 1000);
    return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${s % 60}s`;
}

// MOT DE PASSE — FORCE 

function calculatePasswordStrength(password) {
    let strength = 0;
    if (!password) return 0;
    if (password.length >= 8) strength += 20;
    if (password.length >= 12) strength += 10;
    if (password.length >= 16) strength += 10;
    if (/[a-z]/.test(password)) strength += 15;
    if (/[A-Z]/.test(password)) strength += 15;
    if (/\d/.test(password)) strength += 15;
    if (/[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]/.test(password)) strength += 15;
    return Math.min(strength, 100);
}

function getStrengthLevel(score) {
    if (score < 40) return 'weak';
    if (score < 65) return 'fair';
    if (score < 85) return 'good';
    return 'strong';
}

function getStrengthLabel(level) {
    return { weak: 'Faible', fair: 'Moyen', good: 'Bon', strong: 'Très Bon' }[level] || '';
}

function updatePasswordStrengthBar(inputId) {
    const password = document.getElementById(inputId).value;
    const prefix = inputId === 'input-password' ? 'login' : 'signup';
    const fillEl = document.getElementById(`${prefix}-strength-fill`);
    const textEl = document.getElementById(`${prefix}-strength-text`);

    if (!password) {
        if (fillEl) { fillEl.className = 'password-strength-fill'; fillEl.style.width = '0%'; }
        if (textEl) { textEl.className = 'password-strength-text'; textEl.textContent = 'Force:'; }
        return;
    }
    const level = getStrengthLevel(calculatePasswordStrength(password));
    if (fillEl) fillEl.className = `password-strength-fill ${level}`;
    if (textEl) { textEl.className = `password-strength-text ${level}`; textEl.textContent = getStrengthLabel(level); }
}

// BOUTON CHARGEMENT 

function setButtonLoading(buttonId, isLoading) {
    const button = document.getElementById(buttonId);
    if (!button) return;
    if (isLoading) {
        if (!button.dataset.originalText) button.dataset.originalText = button.innerHTML;
        button.classList.add('loading');
        button.disabled = true;
        button.innerHTML = '<i data-lucide="loader"></i> Chargement...';
        if (typeof lucide !== 'undefined') lucide.createIcons();
    } else {
        button.classList.remove('loading');
        button.disabled = false;
        button.innerHTML = button.dataset.originalText || button.innerHTML;
        if (typeof lucide !== 'undefined') lucide.createIcons();
    }
}

function showError(divId, message, timeout = 3500) {
    const el = document.getElementById(divId);
    if (!el) return;
    const textEl = el.querySelector('[id$="-text"], [class*="text"]') || el;
    if (textEl !== el) textEl.textContent = message;
    else el.textContent = message;
    el.classList.remove('hidden');
    if (timeout) setTimeout(() => el.classList.add('hidden'), timeout);
}

// INSCRIPTION 

async function handleSignup() {
    const username = document.getElementById('signup-username').value.trim();
    const email = document.getElementById('signup-email').value.trim();
    const password = document.getElementById('signup-password').value;
    const voicePhrase = (document.getElementById('signup-voice-phrase')?.value || '').trim().toLowerCase();
    const errDiv = document.getElementById('signup-error');
    const errText = document.getElementById('signup-error-text');

    function showErr(msg) {
        errText.textContent = msg;
        errDiv.classList.remove('hidden');
        setTimeout(() => errDiv.classList.add('hidden'), 3500);
    }

    if (!username || username.length < 3) return showErr("L'identifiant doit faire au moins 3 caractères.");
    if (!email || !email.includes('@')) return showErr('Entrez une adresse email valide.');
    if (!password || password.length < 4) return showErr('Le mot de passe doit faire au moins 4 caractères.');
    if (!voicePhrase || voicePhrase.length < 3) return showErr('Entrez votre phrase secrète vocale (minimum 3 caractères).');

    setButtonLoading('btn-signup', true);
    try {
        const data = await apiRequest('POST', '/auth/register', { username, email, password, voicePhrase });

        errDiv.classList.add('hidden');
        const successDiv = document.createElement('div');
        successDiv.className = 'msg msg-success';
        successDiv.innerHTML = '<i data-lucide="circle-check"></i> Compte créé ! Connectez-vous maintenant.';
        const card = document.getElementById('screen-signup').querySelector('.card');
        card.insertBefore(successDiv, card.querySelector('.form-group'));
        if (typeof lucide !== 'undefined') lucide.createIcons();

        setTimeout(() => {
            ['signup-username', 'signup-email', 'signup-password', 'signup-voice-phrase'].forEach(id => {
                const el = document.getElementById(id);
                if (el) el.value = '';
            });
            successDiv.remove();
            showScreen('screen-login');
            const emailInput = document.getElementById('input-email');
            if (emailInput) { emailInput.value = email; emailInput.focus(); }
            setButtonLoading('btn-signup', false);
        }, 2000);
    } catch (err) {
        showErr(err.message);
        setButtonLoading('btn-signup', false);
    }
}

// ENROL VOCAL PENDANT L'INSCRIPTION 

let activeEnrollRec = null;

function enrollVoice() {
    const SpeechRecognition = window.SpeechRecognition || window.webkitSpeechRecognition;
    const statusEl = document.getElementById('enroll-voice-status');
    const btn = document.getElementById('btn-enroll-voice');
    const waveId = 'enroll-wave-anim';

    // Toggle: arrêt si déjà en cours
    if (activeEnrollRec) {
        activeEnrollRec.stop();
        activeEnrollRec = null;
        return;
    }

    if (!SpeechRecognition) {
        if (statusEl) {
            statusEl.className = 'msg msg-error';
            statusEl.innerHTML = '<i data-lucide="alert-circle"></i> Reconnaissance non disponible. Utilisez Chrome ou Edge.';
            statusEl.classList.remove('hidden');
            if (typeof lucide !== 'undefined') lucide.createIcons();
        }
        return;
    }

    // Barres d'onde animées
    let waveEl = document.getElementById(waveId);
    if (!waveEl) {
        waveEl = document.createElement('div');
        waveEl.id = waveId;
        waveEl.className = 'voice-wave-bar';
        waveEl.innerHTML = '<span></span><span></span><span></span><span></span><span></span>';
        btn.parentNode.insertBefore(waveEl, btn);
    }

    // Bouton en mode recording
    if (btn) {
        btn.classList.add('recording');
        btn.innerHTML = '<span class="mic-dot"></span> Arrêter l\'enregistrement (cliquez)';
    }
    if (statusEl) { statusEl.className = 'msg msg-info'; statusEl.innerHTML = '🎤 Parlez ou cliquez pour arrêter...'; statusEl.classList.remove('hidden'); }

    const resetBtn = () => {
        activeEnrollRec = null;
        if (btn) { btn.classList.remove('recording'); btn.innerHTML = '🎤 Enregistrer ma voix (optionnel — valide la prononciation)'; }
        const w = document.getElementById(waveId); if (w) w.remove();
    };

    activeEnrollRec = new SpeechRecognition();
    activeEnrollRec.lang = 'fr-FR';
    activeEnrollRec.continuous = false;
    activeEnrollRec.interimResults = true;

    activeEnrollRec.onresult = (event) => {
        const transcript = Array.from(event.results).map(r => r[0].transcript).join('').trim().toLowerCase();
        const phraseInput = document.getElementById('signup-voice-phrase');
        if (phraseInput) phraseInput.value = transcript;
        if (statusEl) { statusEl.className = 'msg msg-info'; statusEl.innerHTML = `🎤 Entendu : <strong>"${transcript}"</strong>`; }
    };

    activeEnrollRec.onend = () => {
        const phraseInput = document.getElementById('signup-voice-phrase');
        const transcript = phraseInput ? phraseInput.value.trim() : '';
        resetBtn();
        if (transcript && statusEl) {
            statusEl.className = 'msg msg-success';
            statusEl.innerHTML = `<i data-lucide="check-circle"></i> Phrase validée : <strong>"${transcript}"</strong>`;
            if (typeof lucide !== 'undefined') lucide.createIcons();
        } else if (statusEl) {
            statusEl.className = 'msg msg-error';
            statusEl.innerHTML = '<i data-lucide="alert-circle"></i> Rien entendu. Réessayez.';
            if (typeof lucide !== 'undefined') lucide.createIcons();
        }
    };

    activeEnrollRec.onerror = (e) => {
        if (statusEl) {
            statusEl.className = 'msg msg-error';
            statusEl.textContent = 'Erreur micro : ' + e.error;
        }
        if (btn) { btn.disabled = false; }
    };

    activeEnrollRec.start();
}
function checkUsernameAvailability() {
    const username = document.getElementById('signup-username').value.trim();
    const feedbackDiv = document.getElementById('username-feedback');
    if (!username) { feedbackDiv.classList.add('hidden'); return; }
    feedbackDiv.classList.remove('hidden');
    if (username.length < 3) {
        feedbackDiv.className = 'feedback-message feedback-taken';
        feedbackDiv.innerHTML = '<i data-lucide="alert-circle"></i> Minimum 3 caractères';
    } else {
        feedbackDiv.className = 'feedback-message feedback-available';
        feedbackDiv.innerHTML = '<i data-lucide="check-circle"></i> Format valide';
    }
    if (typeof lucide !== 'undefined') lucide.createIcons();
}

function checkEmailAvailability() {
    const email = document.getElementById('signup-email').value.trim();
    const feedbackDiv = document.getElementById('email-feedback');
    if (!email) { feedbackDiv.classList.add('hidden'); return; }
    feedbackDiv.classList.remove('hidden');
    if (!email.includes('@')) {
        feedbackDiv.className = 'feedback-message feedback-taken';
        feedbackDiv.innerHTML = '<i data-lucide="alert-circle"></i> Email invalide';
    } else {
        feedbackDiv.className = 'feedback-message feedback-available';
        feedbackDiv.innerHTML = '<i data-lucide="check-circle"></i> Format valide';
    }
    if (typeof lucide !== 'undefined') lucide.createIcons();
}

// FACTEUR 1 : LOGIN / MOT DE PASSE 

async function handleLogin() {
    const email = document.getElementById('input-email').value.trim();
    const password = document.getElementById('input-password').value;
    const errDiv = document.getElementById('login-error');

    if (!email || !email.includes('@')) {
        errDiv.textContent = 'Entrez une adresse email valide.';
        errDiv.classList.remove('hidden');
        setTimeout(() => errDiv.classList.add('hidden'), 3000);
        return;
    }

    setButtonLoading('btn-login', true);
    try {
        const data = await apiRequest('POST', '/auth/login', { email, password });

        // Initialiser la session
        session.sessionId = data.sessionId;
        session.userId = data.userId;
        session.username = data.username;
        session.email = data.email;
        session.loginTime = new Date();
        session.ip = fakeIP();
        session.location = fakeLocation();
        session.networkType = fakeNetworkType();
        session.browser = getBrowser();
        session.os = getOS();
        session.factors = ['Login/MDP'];

        errDiv.classList.add('hidden');

        // Passer à l'écran OTP
        showScreen('screen-otp');
        clearOTP();
        setButtonLoading('btn-login', false);

        const emailDisplay = document.getElementById('otp-email-display');
        if (emailDisplay) emailDisplay.textContent = session.email;

        // Mode démo : afficher le code OTP directement
        const demoBox = document.getElementById('demo-box');
        const demoDisplay = document.getElementById('demo-code-display');
        if (data.demoOtp && demoBox && demoDisplay) {
            demoDisplay.textContent = data.demoOtp;
            demoBox.classList.remove('hidden');
        } else if (demoBox) {
            demoBox.classList.add('hidden');
        }

    } catch (err) {
        errDiv.textContent = err.message || 'Identifiant ou mot de passe incorrect.';
        errDiv.classList.remove('hidden');
        setTimeout(() => errDiv.classList.add('hidden'), 3000);
        setButtonLoading('btn-login', false);
    }
}

// FACTEUR 2 : OTP 

const otpInputs = document.querySelectorAll('.otp-box');

otpInputs.forEach((input, index) => {
    input.addEventListener('input', function () {
        this.value = this.value.replace(/\D/g, '').slice(-1);
        if (this.value) {
            this.classList.add('filled');
            if (index < otpInputs.length - 1) otpInputs[index + 1].focus();
            else setTimeout(handleOTP, 150);
        } else {
            this.classList.remove('filled');
        }
    });

    input.addEventListener('keydown', function (e) {
        if (e.key === 'Backspace' && !this.value && index > 0) {
            otpInputs[index - 1].focus();
            otpInputs[index - 1].value = '';
            otpInputs[index - 1].classList.remove('filled');
        }
    });

    input.addEventListener('paste', function (e) {
        e.preventDefault();
        const pasted = (e.clipboardData || window.clipboardData).getData('text').replace(/\D/g, '');
        if (pasted.length === 6) {
            otpInputs.forEach((box, i) => {
                box.value = pasted[i] || '';
                box.classList.toggle('filled', !!box.value);
            });
            setTimeout(handleOTP, 150);
        }
    });
});

function getOTPValue() {
    return Array.from(otpInputs).map(i => i.value).join('');
}

function clearOTP() {
    otpInputs.forEach(i => { i.value = ''; i.classList.remove('filled'); });
    if (otpInputs[0]) otpInputs[0].focus();
}

async function resendOTP() {
    try {
        const data = await apiRequest('POST', '/auth/otp/resend', { sessionId: session.sessionId });
        const msg = document.getElementById('resend-msg');
        if (msg) { msg.classList.remove('hidden'); setTimeout(() => msg.classList.add('hidden'), 3000); }

        // Mise à jour code démo si applicable
        const demoDisplay = document.getElementById('demo-code-display');
        const demoBox = document.getElementById('demo-box');
        if (data.demoOtp && demoDisplay && demoBox) {
            demoDisplay.textContent = data.demoOtp;
            demoBox.classList.remove('hidden');
        }
    } catch (err) {
        console.error('[resendOTP]', err.message);
    }
}

async function handleOTP() {
    const entered = getOTPValue();
    const errDiv = document.getElementById('otp-error');
    const succDiv = document.getElementById('otp-success');

    if (entered.length < 6) return;
    setButtonLoading('btn-otp', true);

    try {
        await apiRequest('POST', '/auth/otp/verify', { sessionId: session.sessionId, otp: entered });

        errDiv.classList.add('hidden');
        succDiv.classList.remove('hidden');
        session.factors.push('Email OTP');

        setTimeout(() => {
            succDiv.classList.add('hidden');
            setButtonLoading('btn-otp', false);
            showVoiceScreen();
        }, 800);
    } catch (err) {
        errDiv.classList.remove('hidden');
        setTimeout(() => {
            errDiv.classList.add('hidden');
            clearOTP();
            setButtonLoading('btn-otp', false);
        }, 2500);
    }
}

// FACTEUR 3 : RECONNAISSANCE VOCALE 

let recognition = null;

function showVoiceScreen() {
    // Réutilise l'écran des questions secrètes en mode voix
    showScreen('screen-secret-question');

    // Adapter les textes de l'écran
    const q1El = document.getElementById('secret-question-text');
    const q2El = document.getElementById('secret-question2-text');
    if (q1El) q1El.textContent = 'Prononcez votre phrase secrète pour vous authentifier.';
    if (q2El) q2El.textContent = '(Assurez-vous d\'être dans un endroit calme)';

    // Adapter les placeholders
    const ans1 = document.getElementById('secret-answer-input');
    const ans2 = document.getElementById('secret-answer2-input');
    if (ans1) { ans1.placeholder = 'Transcription vocale...'; ans1.readOnly = true; ans1.value = ''; }
    if (ans2) { ans2.style.display = 'none'; }   // Masquer le 2e champ (voix = 1 phrase)

    // Adapter le bouton
    const btn = document.getElementById('btn-secret');
    if (btn) {
        btn.innerHTML = '<i data-lucide="mic"></i> Démarrer l\'enregistrement';
        btn.onclick = startVoiceRecognition;
        if (typeof lucide !== 'undefined') lucide.createIcons();
    }

    const errDiv = document.getElementById('secret-error');
    const succDiv = document.getElementById('secret-success');
    if (errDiv) errDiv.classList.add('hidden');
    if (succDiv) succDiv.classList.add('hidden');
}

let activeLoginRec = null;

function startVoiceRecognition() {
    if (activeLoginRec) {
        activeLoginRec.stop();
        activeLoginRec = null;
        return;
    }

    const SpeechRecognition = window.SpeechRecognition || window.webkitSpeechRecognition;
    if (!SpeechRecognition) {
        const errText = document.getElementById('secret-error-text');
        const errDiv = document.getElementById('secret-error');
        if (errText) errText.textContent = 'Votre navigateur ne supporte pas la reconnaissance vocale.';
        if (errDiv) errDiv.classList.remove('hidden');
        return;
    }

    activeLoginRec = new SpeechRecognition();
    activeLoginRec.lang = 'fr-FR';
    activeLoginRec.continuous = false;
    activeLoginRec.interimResults = true;

    const btn = document.getElementById('btn-secret');
    const ans1 = document.getElementById('secret-answer-input');
    if (btn) {
        btn.innerHTML = '<span class="mic-dot" style="display:inline-block;width:8px;height:8px;background:red;border-radius:50%;margin-right:8px;animation:pulse 1s infinite"></span> Arrêter l\'écoute';
        btn.classList.add('recording');
    }

    activeLoginRec.onresult = (event) => {
        const transcript = Array.from(event.results).map(r => r[0].transcript).join('').trim();
        if (ans1) ans1.value = transcript;
    };

    activeLoginRec.onend = () => {
        activeLoginRec = null;
        const transcript = ans1 ? ans1.value.trim() : '';
        if (btn) {
            btn.innerHTML = '<i data-lucide="mic"></i> Démarrer l\'enregistrement';
            btn.classList.remove('recording');
            if (typeof lucide !== 'undefined') lucide.createIcons();
        }
        if (transcript) {
            verifyVoice(transcript);
        }
    };

    activeLoginRec.onerror = (e) => {
        if (e.error !== 'aborted') {
            const errDiv = document.getElementById('secret-error');
            const errText = document.getElementById('secret-error-text');
            if (errText) errText.textContent = 'Erreur micro : ' + e.error;
            if (errDiv) errDiv.classList.remove('hidden');
        }
        activeLoginRec = null;
        if (btn) {
            btn.innerHTML = '<i data-lucide="mic"></i> Démarrer l\'enregistrement';
            btn.classList.remove('recording');
            if (typeof lucide !== 'undefined') lucide.createIcons();
        }
    };

    activeLoginRec.start();
}

async function verifyVoice(transcript) {
    const errDiv = document.getElementById('secret-error');
    const errText = document.getElementById('secret-error-text');
    const succDiv = document.getElementById('secret-success');
    const btn = document.getElementById('btn-secret');

    try {
        const data = await apiRequest('POST', '/auth/voice/verify', {
            sessionId: session.sessionId,
            transcript,
        });

        session.jwtToken = data.token;
        session.factors.push('Phrase Vocale');

        if (errDiv) errDiv.classList.add('hidden');
        if (succDiv) succDiv.classList.remove('hidden');

        setTimeout(() => {
            if (succDiv) succDiv.classList.add('hidden');
            launchDashboard();
        }, 900);

    } catch (err) {
        if (errText) errText.textContent = err.message || 'Phrase vocale incorrecte. Réessayez.';
        if (errDiv) errDiv.classList.remove('hidden');
        setTimeout(() => errDiv.classList.add('hidden'), 3000);

        if (btn) {
            btn.innerHTML = '<i data-lucide="mic"></i> Réessayer';
            btn.disabled = false;
            btn.onclick = startVoiceRecognition;
            if (typeof lucide !== 'undefined') lucide.createIcons();
        }
    }
}

// Fonctions legacy maintenues pour compatibilité HTML
function initSecretQuestion() { showVoiceScreen(); }
function clearSecretAnswer() { showVoiceScreen(); }
// Soumission manuelle
function handleSecretAnswer() {
    const ans = document.getElementById('secret-answer-input');
    if (ans && ans.value.trim() !== '') {
        verifyVoice(ans.value.trim());
    } else {
        const errDiv = document.getElementById('secret-error');
        const errText = document.getElementById('secret-error-text');
        if (errText) errText.textContent = "Veuillez saisir ou dicter votre phrase avant de valider.";
        if (errDiv) errDiv.classList.remove('hidden');
    }
}

// TABLEAU DE BORD 

function launchDashboard() {
    showScreen('screen-dashboard');

    const el = (id) => document.getElementById(id);
    if (el('dash-welcome')) el('dash-welcome').textContent = `Bienvenue, ${session.username} !`;
    if (el('dash-time')) el('dash-time').textContent = `Connecté le ${formatDate(session.loginTime)}`;
    if (el('sess-time')) el('sess-time').textContent = formatDate(session.loginTime);
    if (el('sess-ip')) el('sess-ip').textContent = session.ip;
    if (el('sess-browser')) el('sess-browser').textContent = getBrowser();
    if (el('sess-user')) el('sess-user').textContent = session.username;

    const profilePanel = el('profile-panel');
    if (profilePanel) profilePanel.classList.add('hidden');
    const btnProfile = el('btn-profile');
    if (btnProfile) {
        btnProfile.innerHTML = '<i data-lucide="user-circle"></i> Voir le profil';
        if (typeof lucide !== 'undefined') lucide.createIcons();
    }
}

function showProfile() {
    const panel = document.getElementById('profile-panel');
    const btn = document.getElementById('btn-profile');
    if (!panel) return;
    const isOpen = !panel.classList.contains('hidden');
    if (isOpen) {
        panel.classList.add('hidden');
        if (btn) { btn.innerHTML = '<i data-lucide="user-circle"></i> Voir le profil'; }
    } else {
        const el = (id) => document.getElementById(id);
        if (el('prof-username')) el('prof-username').textContent = session.username;
        if (el('prof-email')) el('prof-email').textContent = session.email;
        if (el('prof-ip')) el('prof-ip').textContent = session.ip;
        if (el('prof-browser')) el('prof-browser').textContent = getBrowser();
        if (el('prof-factors')) el('prof-factors').textContent = session.factors.join('  ');
        panel.classList.remove('hidden');
        if (btn) btn.innerHTML = '<i data-lucide="x"></i> Fermer';
    }
    if (typeof lucide !== 'undefined') lucide.createIcons();
}

// JOURNAL D'ACTIVITÉ 

function showLog() { showScreen('screen-log'); renderLog(); }
function showDashboard() { showScreen('screen-dashboard'); }

async function renderLog() {
    const tbody = document.getElementById('log-tbody');
    const emptyEl = document.getElementById('log-empty');
    const table = document.getElementById('log-table');
    if (!tbody) return;
    tbody.innerHTML = '';

    let logs = [];
    try {
        const data = await apiRequest('GET', '/logs');
        logs = data.logs || [];
    } catch (err) {
        console.error('[renderLog]', err.message);
    }

    if (logs.length === 0) {
        if (emptyEl) emptyEl.classList.remove('hidden');
        if (table) table.style.display = 'none';
        return;
    }
    if (emptyEl) emptyEl.classList.add('hidden');
    if (table) table.style.display = 'table';

    logs.forEach((entry, i) => {
        const statusLabel = entry.status === 'SUCCESS' ? 'Succès' : 'Échec';
        const statusColor = entry.status === 'SUCCESS' ? 'badge-green' : 'badge-red';
        const riskLabel = entry.risk_level === 'HIGH' ? 'Élevé' : entry.risk_level === 'MEDIUM' ? 'Moyen' : 'Faible';
        const riskColor = entry.risk_level === 'HIGH' ? '#ef4444' : entry.risk_level === 'MEDIUM' ? '#f59e0b' : '#22c55e';

        const tr = document.createElement('tr');
        tr.className = 'log-main-row';
        tr.style.cursor = 'pointer';
        tr.setAttribute('onclick', `toggleLogDetail('${i}')`);
        tr.innerHTML = `
          <td style="color:var(--text-muted);font-size:0.78rem;">${logs.length - i}</td>
          <td class="mono" style="white-space:nowrap;">${formatDate(entry.created_at)}</td>
          <td><strong>${entry.username || '—'}</strong></td>
          <td style="font-size:0.84rem;">${entry.event_type}</td>
          <td><span class="method-tag">${entry.event_type.replace(/_/g, ' ')}</span></td>
          <td><span class="badge ${statusColor}">${statusLabel}</span></td>
          <td><span style="font-size:0.75rem;font-weight:600;color:${riskColor};">${riskLabel}</span></td>
          <td style="text-align:center;"><span style="font-size:0.88rem;color:var(--text-muted);">▼</span></td>
        `;
        tbody.appendChild(tr);

        const trDetail = document.createElement('tr');
        trDetail.id = `log-detail-${i}`;
        trDetail.className = 'log-detail-row';
        trDetail.style.display = 'none';
        trDetail.innerHTML = `
          <td colspan="8">
            <div class="log-detail-grid">
              <div class="log-detail-block">
                <div class="log-detail-title"><i data-lucide="globe"></i> Réseau &amp; Localisation</div>
                <div class="log-detail-item"><span>Adresse IP</span><code>${entry.ip_address || '—'}</code></div>
              </div>
              <div class="log-detail-block">
                <div class="log-detail-title"><i data-lucide="monitor"></i> Environnement client</div>
                <div class="log-detail-item"><span>Navigateur</span><code>${entry.browser || '—'}</code></div>
                <div class="log-detail-item"><span>OS</span><code>${entry.os_info || '—'}</code></div>
              </div>
              <div class="log-detail-block">
                <div class="log-detail-title"><i data-lucide="server"></i> Serveur</div>
                <div class="log-detail-item"><span>Code serveur</span><code>${entry.server_code || '—'}</code></div>
                <div class="log-detail-item"><span>Latence</span><code>${entry.latency_ms != null ? entry.latency_ms + ' ms' : '—'}</code></div>
              </div>
              <div class="log-detail-block log-detail-block--full">
                <div class="log-detail-title"><i data-lucide="terminal"></i> User-Agent</div>
                <div class="log-ua">${entry.user_agent || '—'}</div>
              </div>
            </div>
          </td>
        `;
        tbody.appendChild(trDetail);
    });

    if (typeof lucide !== 'undefined') lucide.createIcons();
}

function toggleLogDetail(id) {
    const detail = document.getElementById(`log-detail-${id}`);
    if (!detail) return;
    const isVisible = detail.style.display !== 'none';
    document.querySelectorAll('.log-detail-row').forEach(r => r.style.display = 'none');
    document.querySelectorAll('.log-main-row td:last-child span').forEach(s => s.textContent = '▼');
    if (!isVisible) {
        detail.style.display = 'table-row';
        const arrow = detail.previousElementSibling?.querySelector('td:last-child span');
        if (arrow) arrow.textContent = '▲';
    }
}

// DÉCONNEXION 

async function logout() {
    try {
        if (session.jwtToken) await apiRequest('POST', '/auth/logout');
    } catch (err) {
        console.warn('[logout]', err.message);
    }

    session = {
        sessionId: null, userId: null, username: null, email: null,
        loginTime: null, ip: null, browser: null, os: null, factors: [], jwtToken: null
    };

    ['input-email', 'input-password', 'signup-username', 'signup-email', 'signup-password'].forEach(id => {
        const el = document.getElementById(id);
        if (el) el.value = '';
    });
    clearOTP();

    showScreen('screen-signup');
    const usernameEl = document.getElementById('signup-username');
    if (usernameEl) usernameEl.focus();
}

// ÉVÉNEMENTS 

document.getElementById('toggle-pw')?.addEventListener('click', function () {
    const inp = document.getElementById('input-password');
    const eye = document.getElementById('pw-eye');
    if (!inp) return;
    inp.type = inp.type === 'password' ? 'text' : 'password';
    if (eye) eye.setAttribute('data-lucide', inp.type === 'text' ? 'eye-off' : 'eye');
    if (typeof lucide !== 'undefined') lucide.createIcons();
});

document.getElementById('toggle-signup-pw')?.addEventListener('click', function () {
    const inp = document.getElementById('signup-password');
    const eye = document.getElementById('signup-pw-eye');
    if (!inp) return;
    inp.type = inp.type === 'password' ? 'text' : 'password';
    if (eye) eye.setAttribute('data-lucide', inp.type === 'text' ? 'eye-off' : 'eye');
    if (typeof lucide !== 'undefined') lucide.createIcons();
});

document.getElementById('signup-password')?.addEventListener('input', () => updatePasswordStrengthBar('signup-password'));
document.getElementById('input-password')?.addEventListener('input', () => updatePasswordStrengthBar('input-password'));
document.getElementById('signup-username')?.addEventListener('input', checkUsernameAvailability);
document.getElementById('signup-email')?.addEventListener('input', checkEmailAvailability);

document.getElementById('input-email')?.addEventListener('keydown', e => { if (e.key === 'Enter') document.getElementById('input-password')?.focus(); });
document.getElementById('input-password')?.addEventListener('keydown', e => { if (e.key === 'Enter') handleLogin(); });
document.getElementById('signup-password')?.addEventListener('keydown', e => { if (e.key === 'Enter') document.getElementById('signup-secret-question')?.focus(); });

// INITIALISATION 

document.addEventListener('DOMContentLoaded', function () {
    if (typeof lucide !== 'undefined') lucide.createIcons();
    showScreen('screen-signup');
    document.getElementById('signup-username')?.focus();
});
