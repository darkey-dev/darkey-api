use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use darkey_core::{KdfParams, Vault};
use tokio::sync::{Mutex, RwLock};

use crate::db::Db;
use crate::ratelimit::{AuthLimiter, Limits};

pub const OWNER_SESSION_TTL: Duration = Duration::from_secs(12 * 60 * 60);

#[derive(Clone)]
pub struct AppState(pub Arc<Inner>);

pub struct Inner {
    pub db: Db,
    pub kdf: KdfParams,
    pub vault: RwLock<Option<Vault>>,
    /// Hash of owner session token -> expiry. In memory only: a restart locks everything.
    pub owner_sessions: Mutex<HashMap<[u8; 32], Instant>>,
    pub auth_limiter: AuthLimiter,
}

impl AppState {
    pub fn new(db: Db, kdf: KdfParams) -> Self {
        Self::with_limits(db, kdf, Limits::default())
    }

    pub fn with_limits(db: Db, kdf: KdfParams, limits: Limits) -> Self {
        Self(Arc::new(Inner {
            db,
            kdf,
            vault: RwLock::new(None),
            owner_sessions: Mutex::new(HashMap::new()),
            auth_limiter: AuthLimiter::new(limits),
        }))
    }
}

impl std::ops::Deref for AppState {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}
