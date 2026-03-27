# SecureAuth — Système d'authentification à triple facteur (MFA-3)

SecureAuth est une application web full-stack d'authentification multi-facteurs. Elle implémente un flux complet en trois étapes : login/mot de passe sécurisé, code OTP envoyé par email, et reconnaissance vocale (Speech-to-Text).

## Prérequis

- [Docker](https://docs.docker.com/get-docker/) et [Docker Compose](https://docs.docker.com/compose/) v2+
- Navigateur compatible Web Speech API (Google Chrome ou Microsoft Edge requis pour la biométrie vocale).

## Démarrage Rapide

Le projet est entièrement conteneurisé. Lancez les commandes suivantes dans votre terminal :

```bash
docker compose down -v
docker compose up --build -d
```

Ouvrez ensuite `http://localhost` dans votre navigateur (Chrome/Edge recommandé).

## Variables d'environnement & Configuration (docker-compose.yml)

Les configurations principales se trouvent dans le fichier `docker-compose.yml` :

| Variable | Description | Valeur par défaut / recommandée |
|---|---|---|
| `DEMO_MODE` | Si "true", l'OTP est affiché à l'écran (pas d'envoi d'email). | `"false"` pour la soutenance |
| `SMTP_USER` | Votre adresse email (ex: Gmail) | `votre_email@gmail.com` |
| `SMTP_PASS` | Mot de passe d'application (16 caractères) | `*********` |
| `OTP_TTL_MINUTES` | Durée de validité de l'OTP | `5` |

**Note importante sur l'envoi d'emails Gmail :**
Vous devez obligatoirement générer un "Mot de passe d'application" dans les paramètres de sécurité de votre compte Google pour que Nodemailer puisse envoyer le code OTP. Votre mot de passe usuel sera bloqué par Google.

## Architecture & Services Docker

| Service | Technologie | Rôle |
|---|---|---|
| `frontend` | Nginx Alpine | Sert les fichiers statiques de l'interface utilisateur. |
| `backend` | Node.js / Express | Gère l'API, l'authentification, Nodemailer et le cryptage (bcrypt/JWT). |
| `db` | PostgreSQL 16 | Stocke les utilisateurs, sessions et logs (persistance par volume Docker). |

## Flux d'authentification (Les 3 Facteurs)

1. **Connaissance (Facteur 1)** : Saisie de l'Email + Mot de passe (haché en bcrypt en BDD).
2. **Possession (Facteur 2)** : Saisie du code OTP à 6 chiffres envoyé en temps réel par email via SMTP.
3. **Inhérence (Facteur 3)** : Reconnaissance Vocale. Le système vous demande de prononcer la phrase secrète définie à l'inscription.

## Sécurité & SIEM (Wazuh)

Le système enregistre scrupuleusement chaque événement (succès, échecs, OTP, Voice, déconnexions) en base de données avec des niveaux de risque (Faible, Moyen, Élevé).
Un ensemble de règles spécifiques pour l'intégration SOC/SIEM Wazuh est inclus dans `siem/wazuh-rules/secureauth-rules.xml`.

## Auteur & Cadre Académique

Ce projet a été réalisé en Bachelor 3 - Développeur d'Application dans le cadre du module "Authentification Multi-Facteurs avec Monitoring & Intégration SIEM".
