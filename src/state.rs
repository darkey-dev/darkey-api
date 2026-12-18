use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use darkey_core::{KdfParams, Vault};
use sqlx::SqlitePool;
use tokio::sync::{Mutex, RwLock};

pub const OWNER_SESSION_TTL: Duration = Duration::from_secs(12 * 60 * 60);

#[derive(Clone)]
pub struct AppState(pub Arc<Inner>);

pub struct Inner {
    pub db: SqlitePool,
    pub kdf: KdfParams,
    pub vault: RwLock<Option<Vault>>,
    /// Hash of owner session token -> expiry. In memory only: a restart locks everything.
    pub owner_sessions: Mutex<HashMap<[u8; 32], Instant>>,
}

impl AppState {
    pub fn new(db: SqlitePool, kdf: KdfParams) -> Self {
        Self(Arc::new(Inner {
            db,
            kdf,
            vault: RwLock::new(None),
            owner_sessions: Mutex::new(HashMap::new()),
        }))
    }
}

impl std::ops::Deref for AppState {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}
