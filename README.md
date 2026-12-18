# darkey-api

Serveur HTTPS de Darkey, en Rust (axum + rustls). Il tourne en local (embarqué dans l'app desktop) ou sur un VPS / Docker.

## Sécurité

- **TLS 1.3 uniquement**, échange de clés hybride post-quantique **X25519MLKEM768** en priorité. Il n'y a pas de mode HTTP en clair.
- Secrets chiffrés au repos avec `darkey-core` (XChaCha20-Poly1305, une clé par projet, clé maître protégée par Argon2id).
- Le coffre démarre verrouillé : la clé maître n'est en mémoire qu'après `unlock`, et un redémarrage reverrouille tout.
- Tokens d'agent limités à des projets, avec expiration et révocation. Seul leur hash SHA-256 est stocké.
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
| GET | `/v1/projects/{id}/secrets` | propriétaire | Noms et dates, sans valeurs |
| GET / PUT / DELETE | `/v1/projects/{id}/secrets/{NAME}` | propriétaire | Lire / écrire `{value}` / supprimer |
| GET / POST | `/v1/agents` | propriétaire | Liste / crée `{name, projects, ttl_secs?}` → token d'agent (affiché une seule fois) |
| DELETE | `/v1/agents/{id}` | propriétaire | Révoque |
| POST | `/v1/agent/resolve` | agent | `{project, names?}` → secrets, pour la CLI qui les injecte |
| GET | `/v1/audit` | propriétaire | `?limit=&before_id=` |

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
