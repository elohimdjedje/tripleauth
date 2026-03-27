# Document d'architecture technique
# SecureAuth — Système d'authentification à triple facteur (MFA-3)

Version 2.0 — Mars 2026

## Table des matières

1. Introduction
2. Vue d'ensemble du système
3. Architecture applicative Full-Stack
4. Diagrammes UML
5. Flux d'authentification détaillé
6. Modèle de données PostgreSQL
7. Modèle de menaces STRIDE
8. Mesures de sécurité implémentées
9. Limites et perspectives

## 1. Introduction

### 1.1 Objectif du document

Ce document décrit l'architecture technique du projet SecureAuth, un système d'authentification à triple facteur développé dans le cadre d'un projet académique de sécurité informatique. Il couvre la structure full-stack (Nginx / Node.js / PostgreSQL), les choix technologiques, les flux d'authentification sécurisés, et l'intégration du monitoring SIEM.

### 1.2 Périmètre

SecureAuth est une application web conteneurisée (Docker Compose). Elle offre une séparation stricte entre le client (Frontend HTML/JS), le serveur (Backend Node.js/Express) et la base de données (PostgreSQL 16). L'envoi d'OTP est géré nativement via SMTP (Nodemailer) et le 3ème facteur utilise la Web Speech API pour la vérification vocale.

### 1.3 Contexte

L'utilisation d'un seul facteur d'authentification est insuffisante face aux menaces actuelles. Ce projet répond aux exigences OWASP ASVS en implémentant 3 facteurs issus de catégories distinctes : Connaissance (Mot de passe), Possession (Accès Boîte Mail OTP), Inhérence (Voix).

## 2. Vue d'ensemble du système

### 2.1 Composants principaux

L'architecture repose sur 3 services Docker inter-connectés :

1.  **Frontend (Nginx)** :
    *   Sert les fichiers statiques HTML, CSS et JS (Vanilla).
    *   Le code JS (`app.js`) interagit exclusivement avec l'API REST Backend.
2.  **Backend (Node.js 20)** :
    *   Héberge l'API RESTful sur le port 3000.
    *   Gère le hachage des mots de passe (bcrypt) et JWT.
    *   Établit la connexion SMTP sécurisée avec Nodemailer pour l'envoi OTP.
3.  **Database (PostgreSQL 16)** :
    *   Base relationnelle contenant les tables `users`, `sessions`, et `logs`.
    *   Persistance garantie par les volumes Docker.

## 3. Flux d'authentification détaillé

### 3.1 Inscription sécurisée
L'utilisateur s'inscrit en fournissant un Email, un Mot de passe (qui sera haché via bcrypt), et en prononçant une phrase secrète courte qui sera retranscrite (Speech-to-Text) et stockée en texte clair en BDD pour la vérification future.

### 3.2 Facteur 1 — Connaissance (Mot de passe)
L'utilisateur saisit son adresse mail et son mot de passe. Le Backend compare le hash. Si la validation réussit, une session temporaire est créée dans la BDD.

### 3.3 Facteur 2 — Possession (Code OTP SMTP)
Le backend génère un code OTP aléatoire et l'envoie à l'email de l'utilisateur via Nodemailer (Port 587/465, avec Mot de passe d'application Google). 
Ce token d'autorisation a une durée de vie limitée (`OTP_TTL_MINUTES`).
La saisie est validée côté serveur (jamais côté client).

### 3.4 Facteur 3 — Inhérence (Vérification Vocale)
Grâce à la Web Speech API, l'interface écoute l'utilisateur, enregistre sa voix, la convertit en texte (Speech-to-Text) et envoie la transcription au serveur. Le serveur la normalise et la compare à la phrase enregistrée.
*Note : Conformément aux limitations techniques académiques, il s'agit d'une reconnaissance de phrase et non d'une biométrie du timbre vocal strict.*

## 4. Modèle de données PostgreSQL

Le schéma (`init.sql`) comprend trois tables principales :

### 4.1 Table `users`
*   `id` (UUID, Clé primaire)
*   `username` (VARCHAR)
*   `email` (VARCHAR, Unique)
*   `password_hash` (TEXT, Contient le hash bcrypt)
*   `voice_secret` (VARCHAR, Phrase de reconnaissance)

### 4.2 Table `sessions` (Temporaire)
*   `id` (UUID, Clé primaire)
*   `user_id` (UUID, Clé étrangère)
*   `otp_code` (VARCHAR)
*   `otp_expires_at` (TIMESTAMP)
*   Suivi des étapes : `factor1_ok`, `factor2_ok`, `factor3_ok`.

### 4.3 Table `logs` (Journal Centralisé SIEM)
*   `id` (UUID, Clé primaire)
*   `event_type` (VARCHAR : LOGIN_SUCCESS, OTP_FAIL, LOGOUT, etc.)
*   `user_id` / `username` / `ip_address` / `user_agent`
*   `status` (SUCCESS, FAIL)
*   `risk_level` (LOW, MEDIUM, HIGH)

## 5. Journalisation & SIEM (Monitoring SOC)

Toute tentative ou échec engendre un appel interne à la fonction `addLog()`. 
Les informations sont enrichies (IP, Agent HTTP, Niveau de risque, MS de latence).
Ces données structurelles permettent l'ingestion native par un SIEM type Elastic Stack, Splunk ou Wazuh. Un fichier XML contenant des règles de détection (Brute-force, OTP expiré) de démonstration est fourni dans le dossier `siem/wazuh-rules/`.

## 6. Modèle de menaces STRIDE

| Menace | Résolution & Protections |
|---|---|
| **Spoofing** | Protection stricte via MFA. L'obtention du mot de passe ne suffit pas (Facteur 2 OTP requis). |
| **Tampering** | Validation stricte et hachage côté serveur Backend. BDD non accessible via l'extérieur de Docker. |
| **Repudiation** | Traçabilité exhaustive via la table `logs` indélébile, permettant l'audit post-incident. |
| **Information Disclosure** | Les mots de passe ne sont jamais stockés en clair (bcrypt). L'OTP est injecté temporairement en BDD. |
| **Denial of Service** | *(Limite du prototype)*: Aucun Rate Limiting strict sur les points de terminaison HTTP via Nginx. |
| **Elevation of Privilege**| Impossible par conception : le Dashboard est strictly user-isolated via les requêtes JWT et `user_id`. |

## 7. Limites et perspectives

Bien que répondant à la majorité des recommandations ASVS, ce prototype pédagogique possède quelques limites :
- L'API Voice Recognition repose sur une technologie Front-end (Web Speech API) effectuant du Speech-to-Text, ce qui reste un risque de Spoofing (lecture du texte par une voix de synthèse ou une tierce personne). La véritable biométrie devrait isoler le spectre fréquentiel de l'empreinte vocale côté serveur.
- Aucun Redis n'est utilisé pour le Rate-Limiting.
- Pas de blocage progressif type "Account Lockout" implémenté en dur pour contrer complètement l'énumération par dictionnaire.
