//! Errors returned by the live network runtime.

use ophydra_core::errors::{AdapterError, ErrorCategory};
use ophydra_core::scope::{NetworkScopeViolation, NetworkTransport};
use thiserror::Error;

/// Failure while authorizing, resolving or connecting a live network target.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NetworkRuntimeError {
    /// The target was denied by the authorized network scope.
    #[error("network target denied by scope: {0}")]
    ScopeDenied(#[from] NetworkScopeViolation),
    /// The target transport is not supported by a connector.
    #[error("transport `{0}` is not supported by this connector")]
    UnsupportedTransport(NetworkTransport),
    /// The target transport does not match the connector requirement.
    #[error("expected `{expected}` transport but target uses `{actual}`")]
    InvalidTransport {
        /// Transport required by the connector.
        expected: NetworkTransport,
        /// Transport declared by the target.
        actual: NetworkTransport,
    },
    /// A configured CA file could not be loaded or contained no certificates.
    #[error("invalid CA file: {detail}")]
    InvalidCaFile {
        /// Sanitized failure reason.
        detail: String,
    },
    /// TLS setup or handshake failed.
    #[error("TLS failure for `{host}:{port}`: {detail}")]
    Tls {
        /// Target hostname.
        host: String,
        /// Target port.
        port: u16,
        /// Sanitized failure reason.
        detail: String,
    },
    /// DNS resolution failed.
    #[error("failed to resolve `{host}:{port}`: {detail}")]
    Resolution {
        /// Target hostname.
        host: String,
        /// Target port.
        port: u16,
        /// Sanitized resolution failure summary.
        detail: String,
    },
    /// DNS resolution returned no usable addresses.
    #[error("target `{host}:{port}` resolved to no usable addresses")]
    NoAddresses {
        /// Target hostname.
        host: String,
        /// Target port.
        port: u16,
    },
    /// The connection attempt exceeded the supplied timeout.
    #[error("timed out connecting to `{host}:{port}`")]
    Timeout {
        /// Target hostname.
        host: String,
        /// Target port.
        port: u16,
    },
    /// All connection attempts to resolved addresses failed.
    #[error("failed to connect to `{host}:{port}`: {detail}")]
    Connect {
        /// Target hostname.
        host: String,
        /// Target port.
        port: u16,
        /// Sanitized failure summary.
        detail: String,
    },
}

impl NetworkRuntimeError {
    /// Maps the runtime failure to a sanitized [`AdapterError`].
    #[must_use]
    pub fn to_adapter_error(&self) -> AdapterError {
        let category = match self {
            Self::ScopeDenied(_) => ErrorCategory::PolicyDenied,
            Self::UnsupportedTransport(_)
            | Self::InvalidTransport { .. }
            | Self::InvalidCaFile { .. } => ErrorCategory::Configuration,
            Self::Timeout { .. } => ErrorCategory::Timeout,
            Self::Tls { .. } => ErrorCategory::Protocol,
            Self::Resolution { .. } | Self::NoAddresses { .. } | Self::Connect { .. } => {
                ErrorCategory::Unavailable
            }
        };
        AdapterError::new(category, self.to_string())
    }
}
