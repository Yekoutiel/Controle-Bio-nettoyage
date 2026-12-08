# Contrôle qualité – application web (GHNE)

Application Node.js + base SQLite. Chaque personne se connecte avec un identifiant et un code,
tout le monde voit les mêmes contrôles, et chaque contrôle enregistré génère un PDF.

- **Administrateur** : saisit les contrôles, gère les personnes (onglet « Accès »), les listes (sites, repères, contrôleurs) et peut supprimer des résultats.
- **Contrôleur / entreprise** : saisit les contrôles, consulte Résultats, Présentation et Stat.

## 1. Essayer sur votre ordinateur (Node.js 20 ou plus)

    npm install
    ADMIN_NAME=admin ADMIN_CODE=un-code-de-8-caracteres-ou-plus node server.js

Ouvrez http://localhost:3000. Le compte administrateur est créé au tout premier démarrage (base vide) à partir de ces deux variables.

## 2. Mise en ligne – Option A : serveur loué (VPS) avec Docker (recommandé)

Il faut : un petit serveur Linux (VPS) avec Docker, et un nom de domaine pointant vers l'IP du serveur.

1. Copiez ce dossier sur le serveur.
2. Copiez `.env.example` en `.env` et remplissez DOMAIN, ADMIN_NAME, ADMIN_CODE.
3. Lancez : `docker compose up -d --build`
4. Ouvrez https://votre-domaine : le certificat HTTPS est obtenu automatiquement (Caddy). Ouvrez les ports 80 et 443.

Les données sont dans le volume Docker « data ». Sauvegarde : copiez régulièrement le fichier `controle.db` de ce volume.

## 3. Mise en ligne – Option B : hébergeur « application » (Render, Railway, Fly.io…)

- Déposez le dossier sur GitHub, créez un « Web Service » qui utilise le Dockerfile.
- Variables : ADMIN_NAME, ADMIN_CODE, DATA_DIR=/data
- Ajoutez un **disque persistant** monté sur `/data` (sinon la base est perdue à chaque redémarrage).
- L'hébergeur fournit l'adresse HTTPS.

## Après la mise en service

- Connectez-vous en administrateur, onglet « Accès » : créez un compte par entreprise ou par personne (code de 8 caractères minimum), puis communiquez l'adresse et le code.
- Changer un code : ré-enregistrer le même nom avec un nouveau code.
- ADMIN_NAME / ADMIN_CODE ne servent qu'au premier démarrage.

## Sécurité en place

Codes hachés (scrypt), session en cookie HttpOnly (12 h), blocage après 10 essais en 15 minutes, protection contre les requêtes venant d'autres sites, en-têtes de sécurité. Utilisez toujours HTTPS.
