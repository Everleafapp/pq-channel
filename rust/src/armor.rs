//! Text form for keys and messages: `<label>:<base64url>`.

use crate::bytes::{from_base64url, js_trim, to_base64url};
use crate::error::{Error, Result};

/// The labels the TypeScript package uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArmorLabel {
    /// Hybrid public key.
    PublicKey,
    /// Sealed box.
    Box,
    /// Card-details box.
    Card,
    /// Payment note.
    Note,
    /// Pairing offer (the QR code).
    Pair,
    /// Pairing answer.
    Answer,
    /// ML-DSA-65 public key.
    SigningPublicKey,
}

impl ArmorLabel {
    /// The label text, for example `everleaf-pk`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PublicKey => "everleaf-pk",
            Self::Box => "everleaf-box",
            Self::Card => "everleaf-card",
            Self::Note => "everleaf-note",
            Self::Pair => "everleaf-pair",
            Self::Answer => "everleaf-answer",
            Self::SigningPublicKey => "everleaf-sigpk",
        }
    }
}

/// `<label>:<base64url>`.
pub fn armor(label: ArmorLabel, bytes: &[u8]) -> String {
    format!("{}:{}", label.as_str(), to_base64url(bytes))
}

/// Parse armored text. Surrounding white space (as JavaScript's `trim` defines it) is ignored.
pub fn dearmor(label: ArmorLabel, text: &str) -> Result<Vec<u8>> {
    let s = js_trim(text);
    let prefix = format!("{}:", label.as_str());
    let rest = s
        .strip_prefix(prefix.as_str())
        .ok_or_else(|| Error::invalid(format!("expected \"{prefix}...\"")))?;
    from_base64url(rest)
}
