//! Engine-owned runtime credential outcome types and single-credential adapter.

use std::fmt;

use ophydra_core::credentials::{
    Credential, CredentialCursor, CredentialSource, CredentialSourceError,
};
use ophydra_core::ids::TargetId;
use ophydra_core::models::AuditResult;

/// A credential accepted by a live target during execution.
///
/// This value exists only in memory and is never serialized into history,
/// events or reports. `Debug` output is redacted.
#[derive(Clone)]
pub struct DiscoveredCredential {
    /// Target whose check accepted the credential.
    pub target: TargetId,
    /// Accepted runtime credential.
    pub credential: Credential,
}

impl fmt::Debug for DiscoveredCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscoveredCredential")
            .field("target", &self.target)
            .field("credential", &self.credential)
            .finish()
    }
}

/// Result of an engine run, including ephemeral accepted credentials.
///
/// `result` is the persistable audit result. `discovered` contains runtime
/// credentials accepted by adapters and is only for explicit CLI display; it
/// must never be written to history, reports, events or logs.
#[derive(Debug, Clone)]
pub struct RunOutcome {
    /// Persistable audit result.
    pub result: AuditResult,
    /// Accepted credentials in target order and attempt order.
    pub discovered: Vec<DiscoveredCredential>,
}

/// Adapts the single-credential API to the lazy credential-source contract.
#[derive(Debug)]
pub(crate) struct SingleCredentialSource {
    credential: Credential,
}

impl SingleCredentialSource {
    pub(crate) fn new(credential: Credential) -> Self {
        Self { credential }
    }
}

impl CredentialSource for SingleCredentialSource {
    fn cursor(&self) -> Result<Box<dyn CredentialCursor>, CredentialSourceError> {
        Ok(Box::new(SingleCredentialCursor {
            credential: Some(self.credential.clone()),
        }))
    }
}

struct SingleCredentialCursor {
    credential: Option<Credential>,
}

impl CredentialCursor for SingleCredentialCursor {
    fn next_credential(&mut self) -> Result<Option<Credential>, CredentialSourceError> {
        Ok(self.credential.take())
    }
}
