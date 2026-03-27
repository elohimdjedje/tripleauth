# Plan de présentation — Soutenance
# Module d'Authentification Multi-Facteurs avec SIEM (MFA-3)

Durée estimée : 20 minutes

## Diapositive 1 — Page de titre
- Titre : SecureAuth — Authentification Multi-Facteurs (MFA-3)
- Sous-titre : Développement d'un module MFA robuste, observable et monitorable.
- Nom de l'étudiant, Bachelor 3.

## Diapositive 2 — Sommaire
1. Contexte : Les limites du Mot de Passe unique
2. Objectifs du projet (MFA & SIEM)
3. Architecture Technique (Docker, Node.js, Postgres)
4. Les 3 Facteurs implémentés (Connaissance, Possession, Inhérence)
5. Journalisation et Modèle SIEM (Wazuh)
6. Démonstration Live
7. Limites et Modèle STRIDE
8. Conclusion

## Diapositive 3 — Contexte
- Le vol de mots de passe (Credential Stuffing, Phishing, Brute Force).
- Standard OWASP ASVS : Nécessité de séparer les facteurs pour augmenter le coût de l'attaque.

## Diapositive 4 — Architecture Full-Stack
- **Frontend** : Nginx, Vanilla JS, CSS3, Web Speech API.
- **Backend** : Node.js, Express, Nodemailer SMTP.
- **Database** : PostgreSQL 16 (Volumes Docker).
- Le tout lancé avec un seul `docker-compose up`.

## Diapositive 5 — Facteur 1 : Connaissance (Mot de passe)
- Hachage cryptographique **bcrypt** côté serveur.
- Aucun mot de passe stocké en clair en BDD.

## Diapositive 6 — Facteur 2 : Possession (OTP via Email SMTP)
- Sécurisation du serveur SMTP via Mot de Passe d'Application (App Passwords) Google.
- Envoi dynamique avec une durée de validité (TTL) configurable.
- Validé par le backend, stocké temporairement en base.

## Diapositive 7 — Facteur 3 : Inhérence (Vérification Vocale)
- Enrôlement vocal lors de l'inscription via le microphone.
- Utilisation de la *Web Speech API* (Speech-to-Text) du navigateur.
- Transcription et comparaison sémantique par le backend Node.js.

## Diapositive 8 — Monitoring et SOC/SIEM
- Chaque tentative (réussite ou échec) est journalisée dans la BDD.
- Attribution d'un "Niveau de Risque" (Faible, Moyen, Élevé).
- Préparation d'un fichier XML de détection (Brute-force, OTP Fail) pour l'intégration Wazuh.
- Dashboard d'audit Front-end accessible pour démontrer la traçabilité.

## Diapositive 9 — Démonstration
- Inscription et enrôlement de la voix.
- Connexion F1 (Passe) / F2 (SMTP Email) / F3 (Lecture phrase).
- Démonstration des logs Temps-Réel (Fail au Mot de passe, OTP expiré, Auth Complète).

## Diapositive 10 — Modèle STRIDE & Sécurité
- **Spoofing** mitigé par la combinaison des 3 facteurs.
- **Information Disclosure** protégé par le hachage bcrypt.
- Limite d'architecture : Absence de Rate Limiting WAF (Denial of Service).
- Risque lié au Web Speech API : Ce n'est pas une analyse stricte d'empreinte vocale, la lecture artificielle de la phrase peut duper le système.

## Diapositive 11 — Conclusion et Perspectives
- Objectifs du TP atteints selon le cahier des charges (3 facteurs distincts et architecture conteneurisée).
- Compétences acquises : Nodemailer SMTP, API web vocales, BDD Postgres, Intégration Sécurité applicative.
- Évolution future : Remplacement de l'Email par une application TOTP.
