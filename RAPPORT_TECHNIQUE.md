# Rapport technique final
# Module d'Authentification Multi-Facteurs avec Monitoring & Intégration SIEM (MFA-3)

Version 2.0 — Mars 2026

## Table des matières

1. Introduction générale
2. Contexte et problématique
3. Objectifs du projet et ASVS OWASP
4. Choix techniques et architecture Full-Stack
5. Implémentation détaillée des 3 Facteurs
6. Journalisation centralisée (Monitoring & SIEM)
7. Tests de sécurité et Modèle STRIDE
8. Difficultés rencontrées
9. Conclusion et perspectives

## 1. Introduction générale

Ce rapport documente la conception et l'implémentation du projet **SecureAuth**, un système d'authentification à triple facteur développé dans le cadre du module "Authentification Multi-Facteurs avec Monitoring & Intégration SIEM". 

Le projet a évolué d'un prototype "sans serveur" vers une véritable **infrastructure Full-Stack conteneurisée (Docker)** comprenant un backend Node.js sécurisé, une base de données relationnelle PostgreSQL, et un mécanisme de reconnaissance vocale front-end.


## 2. Contexte et problématique

Face aux attaques modernes (phishing, credential stuffing, force brute), l'authentification par mot de passe simple est obsolète. Plus de 80 % des violations de données impliquent un mot de passe compromis (Verizon 2023).

La problématique centrale de ce projet était : Comment concevoir un module MFA sécurisé, observable, et intégrable dans un écosystème SOC/SIEM tout en garantissant une expérience utilisateur acceptable ?


## 3. Objectifs du projet et ASVS OWASP

Le projet devait impérativement :
- Mettre en œuvre une architecture sécurisée (ASVS).
- Implémenter au minimum 3 facteurs d'authentification de catégories distinctes : Connaissance, Possession, Inhérence.
- Disposer d'un module de monitoring temps réel.
- S'intégrer avec un SIEM (logs CEF/JSON).


## 4. Choix techniques et architecture Full-Stack

Le système a été divisé en trois conteneurs distincts orchestrés par Docker Compose :
1. **Frontend (Nginx)** : Assure la distribution des fichiers statiques.
2. **Backend (Node.js/Express)** : Gère le hachage des mots de passe (bcrypt), l'émission des tokens JWT, et l'envoi sécurisé des mails (Nodemailer via SMTP port 587/465).
3. **Database (PostgreSQL 16)** : Assure la persistance ACID des comptes utilisateurs, des sessions temporaires d'authentification et des logs d'audit.

## 5. Implémentation détaillée des 3 Facteurs

### 5.1 Facteur 1 : Connaissance (Mot de passe bcrypt)
L'utilisateur s'authentifie avec son couple identifiant/mot de passe. Le hachage asynchrone bcrypt protège la BDD contre l'extraction en clair.

### 5.2 Facteur 2 : Possession (OTP par Email / Nodemailer)
Après succès du F1, le serveur Node.js génère un OTP à 6 chiffres et l'envoie en temps réel à l'utilisateur. Le mot de passe d'application Google (App Password) sécurise la transmission SMTP sans exposer les "vrais" mots de passe développeur. Le token a une durée de vie modifiable (`OTP_TTL_MINUTES`).

### 5.3 Facteur 3 : Inhérence (Web Speech API)
L'utilisateur doit prononcer une phrase d'enrôlement. Lors de la connexion, le microphone capture l'audio, le convertit en texte (Speech-to-Text natif navigateur Chrome/Edge) et l'envoie au serveur.
*Note: Cette méthode, bien qu'efficace pour prouver la fonctionnalité vocale, représente une transcription sémantique plus qu'une empreinte biométrique fréquentielle pure, ce qui constitue une limite connue.*


## 6. Journalisation centralisée (Monitoring & SIEM)

Toutes les actions (réussites et échecs) sont stockées dans la table `logs`.
- **Dashboard Front-end** : Permet la visualisation en temps réel de ces logs.
- **Wazuh (SIEM)** : Le dossier `siem/wazuh-rules/` contient un fichier XML de règles (ex: détection brute force via erreurs 401 répétées) prêt à être déployé sur un agent serveur central.

Les événements obligatoires capturés sont : `AUTH_COMPLETE`, `LOGIN_FAIL`, `OTP_SENT`, `OTP_FAIL`, `VOICE_FAIL`, et `LOGOUT`.


## 7. Tests de sécurité et Modèle STRIDE

Les tests d'intégration sont gérés par Jest (`npm test`).
Le modèle STRIDE révèle les points suivants :
- **Spoofing** : Mitigation forte grâce aux 3 canaux indépendants (DB local, Boîte Mail, Voix).
- **Information Disclosure** : Les données sensibles en base sont stockées sous forme de hachages (Bcrypt).
- **Denial of Service** : Pas de rate-limiting côté Nginx (limite identifiée).

## 8. Difficultés rencontrées

1. **Migration d'architecture** : Le passage d'une WebApp utilisant EmailJS / LocalStorage vers une vraie architecture micro-service Node/Postgres a requis la réécriture asynchrone complète du routage (Fetch API).
2. **Reconnaissance vocale** : Dépendance au moteur Speech-to-Text du navigateur client, limitant l'usage à Chrome et Edge pour ce T.P.
3. **Sécurité SMTP Google** : Les nouvelles politiques de Google interdisant les connexions par mot de passe standard ont nécessité de s'adapter et d'utiliser une authentification par Mot de passe d'Application (App Passwords) à 16 caractères pour Nodemailer.

## 9. Conclusion et perspectives

Le projet répond parfaitement aux exigences. Il fournit un environnement Dockerisé fonctionnel doté d'un journal d'activité sophistiqué. Pour une éventuelle mise en production, l'ajout d'une implémentation TOTP (Google Authenticator) au lieu de l'Email, ainsi que l'insertion d'un WAF pour contrer efficacement les attaques DoS, seraient les prochaines priorités.
