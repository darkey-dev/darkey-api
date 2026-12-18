# darkey-api

Serveur HTTPS de Darkey, en Rust (axum + rustls). Il tourne en local (embarqué dans l'app desktop) ou sur un VPS / Docker.

## Sécurité

- **TLS 1.3 uniquement**, échange de clés hybride post-quantique **X25519MLKEM768** en priorité. Il n'y a pas de mode HTTP en clair.
- Secrets chiffrés au repos avec `darkey-core` (XChaCha20-Poly1305, une clé par projet, clé maître protégée par Argon2id).
- Le coffre démarre verrouillé : la clé maître n'est en mémoire qu'après `unlock`, et un redémarrage reverrouille tout.
- Tokens d'agent limités à des projets, avec expiration et révocation. Seul leur hash SHA-256 est stocké.
- Journal d'audit de chaque accès, sans jamais la valeur des secrets.

## Lancer

```bash
cargo run --release
```

| Variable | Défaut | Rôle |
|---|---|---|
| `DARKEY_ADDR` | `127.0.0.1:7700` | Adresse d'écoute |
| `DARKEY_DATA_DIR` | `./darkey-data` | Base SQLite et certificat généré |
| `DARKEY_TLS_CERT` / `DARKEY_TLS_KEY` | (vide) | Certificat PEM. Sans eux, un certificat auto-signé pour `localhost` est créé et son empreinte SHA-256 est affichée au démarrage, pour l'épingler côté client. |

Avec Docker :

```bash
docker build -t darkey-api .
docker run -p 7700:7700 -v darkey-data:/data darkey-api
```

## API

| Méthode | Route | Auth | Rôle |
|---|---|---|---|
| GET | `/v1/vault` | aucune | Coffre initialisé / déverrouillé ? |
| POST | `/v1/vault/init` | aucune | `{password}` → phrase de secours (affichée une seule fois) + token propriétaire |
| POST | `/v1/vault/unlock` | aucune | `{password}` ou `{recovery_phrase}` → token propriétaire (12 h) |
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

## À venir

- Postgres pour le mode VPS (SQLite seulement pour l'instant).
- Limitation du nombre de tentatives de déverrouillage.
- Spec OpenAPI.

- Conception : voir `docs/DESIGN.md` dans `darkey-core`
- Licence : MIT
