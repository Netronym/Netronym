//! The TSIG keys in use, replaced on reload (`[[tsig_key]]`).

use std::sync::{Arc, RwLock};

use netronym_proto::tsig::TsigKeys;

/// Shared by request verification, zone refresh and UPDATE forwarding.
#[derive(Debug, Default)]
pub struct Keyring(RwLock<Arc<TsigKeys>>);

impl Keyring {
    pub fn new(keys: Arc<TsigKeys>) -> Self {
        Keyring(RwLock::new(keys))
    }

    /// The current keys.
    pub fn get(&self) -> Arc<TsigKeys> {
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Replaces the keys; returns whether they changed.
    pub fn set(&self, keys: Arc<TsigKeys>) -> bool {
        let mut cur = self.0.write().unwrap_or_else(|e| e.into_inner());
        if **cur == *keys {
            return false;
        }
        *cur = keys;
        true
    }
}
