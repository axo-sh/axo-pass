use std::sync::Arc;

use axo_pass_core::audit::Action;
use ssh_agent_lib::proto;
use ssh_key::public::KeyData;
use time::UtcDateTime;
use tokio::sync::{Mutex, MutexGuard};

use crate::cli::commands::ssh_agent::audit;
use crate::cli::commands::ssh_agent::credential::Credential;
use crate::cli::commands::ssh_agent::stored_credential::StoredCredential;

/// Credentials added to the agent, shared by all sessions.
///
/// Lookups, listing, and removal first remove the credentials whose lifetime
/// has run out and record an `ssh.key_remove` event for each. An expired key
/// is neither listed nor signed with, so `ssh` reads the key file again and an
/// auto-load key is loaded again on its next use. Removal happens on the next
/// access, not at the moment of expiry.
#[derive(Clone, Default)]
pub struct CredentialStore {
    credentials: Arc<Mutex<Vec<StoredCredential>>>,
}

impl CredentialStore {
    pub async fn push(&self, credential: StoredCredential) {
        self.credentials.lock().await.push(credential);
    }

    pub async fn find(&self, pubkey: &KeyData) -> Option<StoredCredential> {
        let credentials = self.swept().await;
        let found = credentials.iter().find(|cred| has_key(cred, pubkey))?;
        log::debug!("Found {:?}", found);
        Some(found.clone())
    }

    pub async fn remove(&self, pubkey: &KeyData) -> Option<StoredCredential> {
        let mut credentials = self.swept().await;
        let pos = credentials.iter().position(|cred| has_key(cred, pubkey))?;
        Some(credentials.remove(pos))
    }

    pub async fn list(&self) -> Vec<StoredCredential> {
        self.swept().await.clone()
    }

    pub async fn clear(&self) {
        self.credentials.lock().await.clear();
    }

    /// Lock the credentials after removing the expired ones.
    async fn swept(&self) -> MutexGuard<'_, Vec<StoredCredential>> {
        let mut credentials = self.credentials.lock().await;
        let now = UtcDateTime::now();
        let expired: Vec<StoredCredential> = credentials
            .extract_if(.., |cred| cred.is_expired(now))
            .collect();
        if expired.is_empty() {
            return credentials;
        }

        // Record with the lock released. An audit write can block.
        drop(credentials);
        for cred in expired {
            log::debug!("Removing expired {cred:?}");
            audit::record_key_change(
                Action::SshKeyRemove,
                None,
                None,
                &cred.public_key_data(),
                cred.comment().as_deref(),
                &[("reason", "expired".to_string())],
            );
        }
        self.credentials.lock().await
    }
}

fn has_key(cred: &StoredCredential, pubkey: &KeyData) -> bool {
    TryInto::<proto::Identity>::try_into(cred)
        .is_ok_and(|identity| *identity.credential.key_data() == *pubkey)
}
