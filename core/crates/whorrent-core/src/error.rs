//! Error type shared by every layer of the Whorrent core.

use std::fmt;

/// Result alias used across the crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Every failure mode the core can surface to its callers.
#[derive(Debug)]
pub enum Error {
    /// A caller supplied an argument that violates an API contract.
    InvalidArgument(String),
    /// The requested item does not exist (torrent, route, shard, ...).
    NotFound(String),
    /// A remote peer, index shard or peer returned a malformed answer.
    Protocol(String),
    /// A cryptographic operation failed (authentication tag mismatch, ...).
    Crypto(String),
    /// I/O failure while touching the blinded store or the config directory.
    Io(std::io::Error),
    /// A safety invariant was violated. These are always bugs, never user errors.
    Invariant(String),
    /// The feature is not implemented in this build (e.g. lattice single server PIR).
    Unsupported(String),
    /// Serialisation failure.
    Serde(serde_json::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidArgument(m) => write!(f, "invalid argument: {m}"),
            Error::NotFound(m) => write!(f, "not found: {m}"),
            Error::Protocol(m) => write!(f, "protocol error: {m}"),
            Error::Crypto(m) => write!(f, "crypto error: {m}"),
            Error::Io(e) => write!(f, "io error: {e}"),
            Error::Invariant(m) => write!(f, "safety invariant violated: {m}"),
            Error::Unsupported(m) => write!(f, "unsupported: {m}"),
            Error::Serde(e) => write!(f, "serialisation error: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            Error::Serde(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Error::Serde(e)
    }
}

impl Error {
    /// Short, stable machine readable code (used by the Android UI and the QA console).
    pub fn code(&self) -> &'static str {
        match self {
            Error::InvalidArgument(_) => "invalid_argument",
            Error::NotFound(_) => "not_found",
            Error::Protocol(_) => "protocol",
            Error::Crypto(_) => "crypto",
            Error::Io(_) => "io",
            Error::Invariant(_) => "invariant",
            Error::Unsupported(_) => "unsupported",
            Error::Serde(_) => "serde",
        }
    }
}
