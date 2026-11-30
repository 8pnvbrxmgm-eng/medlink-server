# Medlink — serveur (Node.js + PostgreSQL)

Le site (`public/index.html`) détecte automatiquement ce serveur : les comptes, rendez-vous,
fichiers et notifications sont alors **partagés entre tous les appareils**.

## Déployer sur Render
1. Créez un dépôt GitHub et envoyez-y le contenu de ce dossier (sans `node_modules`).
2. Sur render.com : **New → Blueprint**, choisissez le dépôt (le fichier `render.yaml` crée le site web et la base PostgreSQL).
   - Renseignez `ADMIN_EMAIL` et `ADMIN_PASSWORD` (votre propre compte administrateur).
   - `NO_DEMO=1` pour démarrer **sans** comptes/rendez-vous de démonstration (recommandé pour un vrai usage).
3. Attendez la fin du déploiement, puis ouvrez l'adresse `https://…onrender.com`.

Sans Blueprint : créez une base **PostgreSQL** et un **Web Service** (Build : `npm install`, Start : `node server.js`),
puis ajoutez les variables ci-dessous.

| Variable | Rôle |
|---|---|
| `DATABASE_URL` | Connexion PostgreSQL (sans elle : fichier JSON local, **perdu à chaque redéploiement** sur Render) |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD` | Compte administrateur créé au **premier** démarrage |
| `NO_DEMO` | `1` = pas de données de démonstration (premier démarrage seulement) |
| `PGSSL` | `disable` si la base refuse la connexion SSL |
| `DATA_DIR` | Dossier du fichier JSON (mode sans PostgreSQL) |

Sans `ADMIN_PASSWORD`, l'administrateur par défaut est `admin@mustapha.dz` / `Admin2026!` et les comptes de
démonstration utilisent `demo1234` : **à changer avant tout usage réel**.

## Test local
```
npm install
node server.js        # http://localhost:3000
```

## Sécurité (ce qui est en place)
- Mots de passe : SHA-256 côté navigateur puis scrypt salé côté serveur ; jamais renvoyés aux clients.
- Chaque rôle ne reçoit que ses données (le patient voit son dossier, le médecin ses patients, etc.).
- Écritures contrôlées par rôle côté serveur ; double réservation d'un même créneau refusée.
- Limitation des essais de connexion et de la vérification de réservation.

## Limites à connaître
- Les rappels sont des notifications dans le site (pas de SMS/e-mail) : le patient les voit en ouvrant le site.
- Les fichiers (radios, analyses) sont enregistrés dans la base : prévoir un stockage dédié pour un gros volume.
- Pas de sauvegardes automatiques ni d'audit : à mettre en place (données de santé).
- Les numéros d'urgence, le plan de l'hôpital et la FAQ doivent être validés par l'hôpital.
