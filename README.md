# darkey-api

Serveur HTTPS de Darkey, en Rust (axum + rustls). Il tourne en local (embarqué dans l'app desktop) ou sur un VPS / Docker.

## Sécurité

- **TLS 1.3 uniquement**, échange de clés hybride post-quantique **X25519MLKEM768** en priorité. Il n'y a pas de mode HTTP en clair.
- Secrets chiffrés au repos avec `darkey-core` (XChaCha20-Poly1305, une clé par projet, clé maître protégée par Argon2id).
- Le coffre démarre verrouillé : la clé maître n'est en mémoire qu'après `unlock`, et un redémarrage reverrouille tout.
- Tokens d'agent limités à des projets, avec expiration et révocation. Seul leur hash SHA-256 est stocké. Un accès à un projet peut lui-même être temporaire (voir les demandes d'accès) : passé son échéance, il ne compte plus.
- Journal d'audit de chaque accès, sans jamais la valeur des secrets.
- Protection contre la force brute sur `/v1/vault/unlock` et `/v1/vault/init` : chaque tentative compte comme un échec tant qu'elle n'a pas réussi. Au-delà de 5 échecs par client (une adresse IPv4, ou un /64 en IPv6), chaque nouvel échec double l'attente, jusqu'à 15 min ; au-delà de 20 échecs tous clients confondus, jusqu'à 1 min (assez pour ralentir une attaque distribuée, trop peu pour bloquer le propriétaire). Réponse `429` avec l'en-tête `Retry-After`. Compteurs en mémoire, remis à zéro par un succès ou après 1 h sans tentative.

## Lancer

```bash
cargo run --release
```

| Variable | Défaut | Rôle |
|---|---|---|
| `DARKEY_ADDR` | `127.0.0.1:7700` | Adresse d'écoute |
| `DARKEY_DATA_DIR` | `./darkey-data` | Base SQLite et certificat généré |
| `DARKEY_DATABASE_URL` | (vide) | `postgres://utilisateur:motdepasse@hôte/base` pour le mode VPS (ou `sqlite:chemin`). Sans elle, SQLite dans `DARKEY_DATA_DIR`. Ajouter `?sslmode=require` pour une base distante. |
| `DARKEY_TLS_CERT` / `DARKEY_TLS_KEY` | (vide) | Certificat PEM. Sans eux, un certificat auto-signé pour `localhost` est créé et son empreinte SHA-256 est affichée au démarrage, pour l'épingler côté client. |

Avec Docker :

```bash
docker build -t darkey-api .
docker run -p 7700:7700 -v darkey-data:/data darkey-api
```

Avec Postgres (mode VPS) :

```bash
docker run -p 7700:7700 -v darkey-data:/data \
  -e DARKEY_DATABASE_URL=postgres://darkey:motdepasse@db:5432/darkey darkey-api
```

Les migrations sont appliquées au démarrage (`migrations/sqlite` ou `migrations/postgres`). Le volume `/data` reste utile pour le certificat auto-signé.

### Embarquer l'API

`darkey_api::open_db(chemin)` ouvre une base SQLite, `darkey_api::connect_db(url)` une base SQLite ou Postgres ; les deux renvoient un `Db` à passer à `AppState::new`. Pour que la limitation des tentatives distingue les clients, servir le routeur avec `router(state).into_make_service_with_connect_info::<SocketAddr>()`. Sans cela, tous les clients partagent un seul compteur. Les en-têtes `X-Forwarded-For` ne sont pas pris en compte : derrière un reverse proxy, tous les clients partagent aussi un compteur.

## API

La spec complète (routes, authentification, corps, codes d'erreur) est dans [`openapi.yaml`](openapi.yaml), servie aussi sur `GET /v1/openapi.yaml`. Deux schémas d'authentification `Bearer` : propriétaire (`dk_owner_…`) et agent (`dk_agent_…`). Les erreurs sont en JSON : `{"error": "…"}`.

| Méthode | Route | Auth | Rôle |
|---|---|---|---|
| GET | `/v1/health` | aucune | `ok` |
| GET | `/v1/openapi.yaml` | aucune | Spec OpenAPI 3.1 |
| GET | `/v1/vault` | aucune | Coffre initialisé / déverrouillé ? Nom d'utilisateur (`username`, `null` si absent) |
| POST | `/v1/vault/init` | aucune | `{password, username?}` (nom de 1 à 64 caractères après suppression des espaces autour, sans caractère de contrôle) → phrase de secours (affichée une seule fois) + token propriétaire. Limité (`429`). |
| POST | `/v1/vault/unlock` | aucune | `{password}` ou `{recovery_phrase}` → token propriétaire (12 h). Limité (`429`). |
| POST | `/v1/vault/lock` | propriétaire | Efface la clé maître de la mémoire et ferme les sessions |
| PUT | `/v1/vault/password` | propriétaire | `{new_password}` |
| GET / POST | `/v1/projects` | propriétaire | Liste / crée un projet `{name}` |
| DELETE | `/v1/projects/{id}` | propriétaire | Supprime le projet et ses secrets |
| POST | `/v1/projects/{id}/rotate` | propriétaire | Nouvelle clé de projet, secrets re-chiffrés |
| GET | `/v1/projects/{id}/secrets` | propriétaire | Noms, type (`kind`), nom de fichier, taille et dates, sans valeurs |
| GET / PUT / DELETE | `/v1/projects/{id}/secrets/{NAME}` | propriétaire | Lire / écrire `{value}` ou `{kind: "file", filename, content_b64}` / supprimer |
| GET / POST | `/v1/agents` | propriétaire | Liste (avec `grants` : échéance de chaque accès projet, et `secret_grants` : clés ouvertes une à une) / crée `{name, projects, ttl_secs?}` → token d'agent (affiché une seule fois) |
| DELETE | `/v1/agents/{id}` | propriétaire | Révoque |
| POST | `/v1/agent/resolve` | agent | `{project, names?}` → `{secrets, files}`, pour la CLI qui les injecte ; sans le projet entier, seulement les clés accordées |
| GET | `/v1/agent/me` | agent | L'agent, ses projets (`projects`) et les clés accordées une à une (`secrets`), avec échéances, jamais de valeur |
| GET | `/v1/agent/catalog` | agent | Tous les projets et les noms de leurs clés, avec ce que l'agent peut déjà utiliser (voir plus bas), jamais de valeur. Permission `keys.list` |
| POST | `/v1/agent/access-requests` | agent | `{project, secret?, reason, ttl_secs?}` → `202 {id, status, expires_at}` ; sans `secret` : le projet entier |
| GET | `/v1/agent/access-requests/{id}` | agent | `{id, status, project_id, secret, granted_until}` ; seul l'agent demandeur peut la lire |
| GET | `/v1/access-requests` | propriétaire | `?status=pending` : demandes en attente, les plus anciennes d'abord |
| POST | `/v1/access-requests/{id}/approve` | propriétaire | `{ttl_secs?}` (1 h à 90 j) → ouvre la clé demandée et elle seule, ou le projet entier, pour la durée choisie → `{id, status, granted_ttl_secs, granted_until}` |
| POST | `/v1/access-requests/{id}/deny` | propriétaire | Refuse |
| GET | `/v1/audit` | propriétaire | `?limit=&before_id=` |

### Secrets fichiers

Un secret est soit un texte (`kind: "text"`, par défaut), soit un fichier (`kind: "file"`) : clé `.p8` d'Apple, certificat `.p12`, `.pem`, clé privée… Le fichier est envoyé en base64 standard (avec `=`), puis cette chaîne est chiffrée comme un secret texte. Limites : 1 Mio une fois décodé, nom de fichier de 1 à 255 caractères, sans `/`, `\`, caractère de contrôle, ni `.` / `..`. Au-delà, ou en base64 invalide, réponse `400`.

- `PUT /v1/projects/{id}/secrets/APPLE_KEY` avec `{"kind": "file", "filename": "AuthKey_ABC123.p8", "content_b64": "…"}`.
- La lecture par le propriétaire renvoie `{"name", "kind": "file", "filename", "content_b64"}` (ou `{"name", "kind": "text", "value"}`).
- `/v1/agent/resolve` renvoie les textes dans `secrets` (inchangé) et les fichiers dans `files` : `{"APPLE_KEY": {"filename", "content_b64"}}`, toujours présent. La CLI écrit chaque fichier dans un dossier temporaire privé et passe son chemin à l'agent.
- La rotation de clé re-chiffre aussi les fichiers.

### Demandes d'accès

Un agent peut demander l'accès à **une clé** (un secret) d'un projet qui ne lui est pas ouvert, ou, si sa tâche en a vraiment besoin, au **projet entier**, avec une justification. Le propriétaire répond Oui ou Non, en général depuis la popup de l'app desktop, et **choisit la durée**. Un « oui » ouvre ce qui est demandé, pas plus : la clé seule, ou toutes les clés du projet, toujours pour une durée limitée.

0. L'agent trouve le nom exact du projet et de la clé avec `GET /v1/agent/catalog` : le propriétaire n'a pas à les lui dicter. Réponse `{"projects": [{"id", "name", "access", "expires_at", "secrets": [{"name", "kind", "access", "expires_at"}]}]}`, projets triés par nom, clés triées par nom. `access` du projet vaut `full` (projet entier ouvert), `partial` (des clés accordées une à une) ou `none` ; `access` d'une clé dit si l'agent peut l'utiliser maintenant, `expires_at` quand cet accès finit (`null` : permanent, ou sans accès). Ni valeur, ni nom de fichier (le `kind`, `text` ou `file`, suffit), ni taille, ni date. Journalisé `agent.catalog`. Réservé aux agents créés avec la permission `keys.list` (`"permissions": ["keys.list"]` dans `POST /v1/agents`, case « Lister les clés » dans l'app) : sans elle, `403`.
1. L'agent envoie `POST /v1/agent/access-requests` avec `{"project": "<id ou nom>", "secret": "STRIPE_KEY", "reason": "…", "ttl_secs": 3600}`. Sans `secret` (absent ou `null`), la demande porte sur le projet entier. La raison fait de 1 à 500 caractères après suppression des espaces autour, sans caractère de contrôle autre que le saut de ligne et la tabulation. `ttl_secs` est la durée que l'agent **propose**, de 60 s à 90 jours (7 776 000), 3 600 par défaut. Réponse `202`. Projet ou clé inconnus : `404`. `secret` vide : `400`. L'agent a déjà le projet entier, ou (demande de clé) un accès encore valide à cette clé, ou la même demande (même projet, même clé ou projet entier) est déjà en attente : `409`. Plus de 3 demandes en attente pour cet agent : `429` avec `Retry-After`. Un agent révoqué ou expiré reçoit `401`.
2. Le propriétaire voit la demande dans `GET /v1/access-requests?status=pending` (nom de l'agent, du projet, de la clé `secret_name` ou `null` pour le projet entier, raison, durée proposée `ttl_secs`, échéance). Il a 10 minutes pour répondre ; ensuite la demande passe à `expired`. La raison est écrite par l'agent : à afficher en texte brut.
3. `approve` accepte un corps facultatif `{"ttl_secs": N}` : la durée choisie par le propriétaire, de 3 600 (1 h) à 7 776 000 (90 jours) ; sans corps, la durée proposée par l'agent. Une demande de clé ouvre cette clé seule jusqu'à maintenant + durée (table `agent_secret_grants`). Une demande de projet entier ouvre tout le projet jusqu'à maintenant + durée (ligne `agent_projects` avec `expires_at`, jamais permanente). Un accès plus long n'est pas raccourci, et un accès permanent au projet reste permanent. La durée accordée est enregistrée sur la demande (`granted_ttl_secs`) et dans le journal. Réponse `{id, status: "approved", granted_ttl_secs, granted_until}`. Durée hors bornes : `400`. `deny` refuse. Une demande qui n'est plus en attente, ou dont la clé a été supprimée, répond `409`.
4. L'agent suit l'état avec `GET /v1/agent/access-requests/{id}` (`pending`, `approved`, `denied` ou `expired`, `secret` et `granted_until`, la fin réelle de l'accès accordé).
5. `POST /v1/agent/resolve` sur ce projet renvoie alors toutes les clés (projet entier), ou les seules clés accordées (filtrées par `names` si présent) ; une autre clé du projet reste absente, et la demander est journalisé comme refusé. Sans accès valide : `403`.

Supprimer la clé ou le projet supprime l'accès accordé ; une demande en attente pour une clé supprimée passe à `expired`. Les demandes d'avant les clés une à une (projet entier, sans clé) encore en attente ont été passées à `expired` par la migration 0005.

Journal d'audit : `access.request`, `access.approve`, `access.deny` (avec le nom de la clé, vide pour le projet entier) ; `access.approve` note la durée accordée dans `detail` (`ttl_secs=86400`). Les accès temporaires expirés ne comptent plus pour `/v1/agent/resolve`, `/v1/agent/me` ni `GET /v1/agents`.

## Tests

```bash
cargo test
```

Pour lancer aussi les tests sur Postgres (comme la CI) :

```bash
DARKEY_TEST_POSTGRES_URL=postgres://postgres:postgres@localhost:5432/darkey_test cargo test
```

Chaque test crée alors son propre schéma dans cette base.

- Conception : voir `docs/DESIGN.md` dans `darkey-core`
- Licence : MIT
