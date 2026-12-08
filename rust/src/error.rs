//! One error type for the crate.

use core::fmt;

/// What went wrong, in broad terms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// A box, frame or answer could not be opened: wrong key, wrong context, wrong kind, a changed byte, an expired
    /// box, or a suite the caller does not accept. (`DecryptError` in the TypeScript package.)
    Decrypt,
    /// An argument was malformed: a key of the wrong length, an out-of-range option, a card that fails its checks.
    InvalidInput,
    /// The operating system's random source failed.
    Random,
}

/// The error returned by every fallible function in this crate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    message: String,
}

impl Error {
    pub(crate) fn decrypt(message: impl Into<String>) -> Self {
        Self {
            kind: ErrorKind::Decrypt,
            message: message.into(),
        }
    }

    /// The generic "could not open" error, with the same wording as the TypeScript package.
    pub(crate) fn decrypt_default() -> Self {
        Self::decrypt("decryption failed: wrong key, wrong context, or the message was changed")
    }

    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self {
            kind: ErrorKind::InvalidInput,
            message: message.into(),
        }
    }

    pub(crate) fn random() -> Self {
        Self {
            kind: ErrorKind::Random,
            message: "no secure random source".into(),
        }
    }

    /// The broad kind of the error.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// A short human-readable description.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

/// Shorthand for `Result<T, pq_channel::Error>`.
pub type Result<T> = core::result::Result<T, Error>;
